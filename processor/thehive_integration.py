import redis
import json
import os
import time
import requests
from dotenv import load_dotenv

load_dotenv()

THEHIVE_URL = os.getenv("THEHIVE_URL")
THEHIVE_API_KEY = os.getenv("THEHIVE_API_KEY")

CORTEX_NAME = "Cortex"
ANALYZER_ID = "AbuseIPDB_2_0"

HEADERS = {
    "Authorization": f"Bearer {THEHIVE_API_KEY}",
    "Content-Type": "application/json",
}

r = redis.Redis(host="localhost", port=6379, decode_responses=True)

SEVERITY_MAP = {
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "CRITICAL": 4,
}

def build_case_payload(incident):
    risk = incident.get("risk", "LOW")
    severity = SEVERITY_MAP.get(risk, 1)
    title = f"[{risk}] Suspicious activity from {incident['srcip']} -> {incident['target_agent']}"
    description = (
        f"**Automated incident created by SOC processing engine**\n\n"
        f"- Source IP: {incident['srcip']}\n"
        f"- Target Agent: {incident['target_agent']}\n"
        f"- Alert Count: {incident['alert_count']}\n"
        f"- Max Wazuh Rule Level: {incident['max_level']}\n"
        f"- Rule IDs: {', '.join(incident['rule_ids'])}\n"
        f"- Descriptions:\n"
        + "\n".join(f"  - {d}" for d in incident["descriptions"])
        + f"\n- First Seen: {incident['first_seen']}\n"
        f"- Last Seen: {incident['last_seen']}\n"
        f"- Duration: {incident['duration_seconds']}s\n"
        f"- Internal Incident ID: {incident['incident_id']}"
    )
    return {
        "title": title,
        "description": description,
        "severity": severity,
        "tlp": 2,
        "pap": 2,
        "tags": ["automated", "wazuh", risk.lower(), incident["srcip"]],
    }

def create_case(incident):
    payload = build_case_payload(incident)
    resp = requests.post(
        f"{THEHIVE_URL}/api/v1/case",
        headers=HEADERS,
        json=payload,
        timeout=10,
    )
    if resp.status_code in (200, 201):
        data = resp.json()
        case_id = data.get("_id")
        case_number = data.get("number")
        print(f"[CASE CREATED] #{case_number} - {data.get('title')}")
        return case_id
    else:
        print(f"[ERROR] Failed to create case: {resp.status_code} - {resp.text}")
        return None

def add_observable(case_id, srcip):
    payload = {
        "dataType": "ip",
        "data": [srcip],
        "message": "Automatically added by SOC integration script",
        "tlp": 2,
        "pap": 2,
        "ioc": True,
    }
    resp = requests.post(
        f"{THEHIVE_URL}/api/v1/case/{case_id}/observable",
        headers=HEADERS,
        json=payload,
        timeout=10,
    )
    if resp.status_code in (200, 201):
        data = resp.json()
        observable_id = data[0]["_id"] if isinstance(data, list) else data.get("_id")
        print(f"[OBSERVABLE ADDED] {srcip} -> {observable_id}")
        return observable_id
    else:
        print(f"[ERROR] Failed to add observable: {resp.status_code} - {resp.text}")
        return None

def run_analyzer(observable_id):
    payload = {
        "cortexId": CORTEX_NAME,
        "artifactId": observable_id,
        "analyzerId": ANALYZER_ID,
    }
    resp = requests.post(
        f"{THEHIVE_URL}/api/connector/cortex/job",
        headers=HEADERS,
        json=payload,
        timeout=10,
    )
    if resp.status_code in (200, 201):
        data = resp.json()
        print(f"[ANALYZER TRIGGERED] job {data.get('_id')} - status: {data.get('status')}")
    else:
        print(f"[ERROR] Failed to trigger analyzer: {resp.status_code} - {resp.text}")

def main():
    print("TheHive integration started. Waiting for incidents...")
    while True:
        _, raw = r.blpop("soc_incidents")
        incident = json.loads(raw)
        print(f"[INCIDENT RECEIVED] {incident['srcip']} - {incident['risk']}")

        case_id = create_case(incident)
        if case_id:
            time.sleep(1)
            observable_id = add_observable(case_id, incident["srcip"])
            if observable_id:
                time.sleep(1)
                run_analyzer(observable_id)

if __name__ == "__main__":
    main()
