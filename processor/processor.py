import os
from dotenv import load_dotenv
load_dotenv()

import redis
import json
import time
import uuid
import psycopg2
from datetime import datetime, timezone

r = redis.Redis(host="localhost", port=6379, decode_responses=True)

pg_conn = psycopg2.connect(
    host="localhost",
    port=5432,
    dbname="soc_automation",
    user="soc",
    password=os.getenv("SOC_DB_PASSWORD")
)
pg_conn.autocommit = True

INCIDENT_WINDOW = 60  # seconds of inactivity before closing an incident
incidents = {}        # (srcip, category) -> incident dict

TRUSTED_IPS = {
    "192.168.56.1",   # host machine
    "192.168.56.10",  # wazuh manager
    "192.168.56.30",  # Windows10 endpoint
}

# Rule-id -> attack category, so scenarios never get merged together
UNAUTHORIZED_ACCESS_RULES = {"100101", "92653", "92657"}
BRUTE_FORCE_RULES = {"5710", "5712", "5503", "5551", "5716", "5720", "40112"}
PORT_SCAN_RULES = {"100100"}
FILE_INTEGRITY_RULES = {"550", "553", "554"}  # Wazuh built-in syscheck/FIM rules
RANSOMWARE_RULES = {"100200"}  # mass file-change correlation rule

def classify_category(rule_id):
    if rule_id in RANSOMWARE_RULES:
        return "ransomware"
    if rule_id in UNAUTHORIZED_ACCESS_RULES:
        return "unauthorized_access"
    if rule_id in BRUTE_FORCE_RULES:
        return "brute_force"
    if rule_id in PORT_SCAN_RULES:
        return "port_scan"
    if rule_id in FILE_INTEGRITY_RULES:
        return "file_integrity"
    return "other"

def risk_level(level):
    if level >= 14:
        return "CRITICAL"
    elif level >= 10:
        return "HIGH"
    elif level >= 5:
        return "MEDIUM"
    else:
        return "LOW"

def add_to_incident(alert):
    rule = alert.get("rule", {})
    data = alert.get("data", {})
    agent = alert.get("agent", {})

    rule_id_str = str(rule.get("id"))
    category = classify_category(rule_id_str)

    if category in ("file_integrity", "ransomware"):
        # Host-based detection: no attacker IP exists in the alert.
        # Use the affected host's own IP as the grouping key instead.
        srcip = agent.get("ip") or agent.get("name") or "unknown-host"
    else:
        srcip = data.get("srcip")
        if not srcip:
            srcip = data.get("win", {}).get("eventdata", {}).get("ipAddress")
        if not srcip:
            print(f"[SKIPPED - no srcip] {rule.get('description')}")
            return
        if srcip in TRUSTED_IPS:
            print(f"[SKIPPED - trusted IP {srcip}] {rule.get('description')}")
            return

    level = rule.get("level", 0)
    now = time.time()
    key = (srcip, category)

    if key not in incidents:
        incidents[key] = {
            "srcip": srcip,
            "category": category,
            "target_agent": agent.get("name"),
            "first_seen": now,
            "last_seen": now,
            "max_level": level,
            "alert_count": 0,
            "rule_ids": set(),
            "descriptions": set(),
        }

    inc = incidents[key]
    inc["last_seen"] = now
    inc["alert_count"] += 1
    inc["max_level"] = max(inc["max_level"], level)
    inc["rule_ids"].add(rule.get("id"))
    inc["descriptions"].add(rule.get("description"))

def to_json_payload(inc):
    return {
        "incident_id": str(uuid.uuid4()),
        "srcip": inc["srcip"],
        "category": inc["category"],
        "target_agent": inc["target_agent"],
        "alert_count": inc["alert_count"],
        "risk": risk_level(inc["max_level"]),
        "max_level": inc["max_level"],
        "rule_ids": sorted(inc["rule_ids"]),
        "descriptions": sorted(inc["descriptions"]),
        "first_seen": datetime.fromtimestamp(inc["first_seen"], tz=timezone.utc).isoformat(),
        "last_seen": datetime.fromtimestamp(inc["last_seen"], tz=timezone.utc).isoformat(),
        "duration_seconds": round(inc["last_seen"] - inc["first_seen"], 1),
    }

def save_to_postgres(payload):
    try:
        with pg_conn.cursor() as cur:
            cur.execute("""
                INSERT INTO incidents
                (incident_id, srcip, target_agent, alert_count, risk, max_level,
                 rule_ids, descriptions, first_seen, last_seen, duration_seconds)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """, (
                payload["incident_id"],
                payload["srcip"],
                payload["target_agent"],
                payload["alert_count"],
                payload["risk"],
                payload["max_level"],
                ",".join(payload["rule_ids"]),
                " | ".join(payload["descriptions"]),
                payload["first_seen"],
                payload["last_seen"],
                payload["duration_seconds"],
            ))
    except Exception as e:
        print(f"[POSTGRES ERROR] {e}")

def close_expired_incidents():
    now = time.time()
    closed = [key for key, inc in incidents.items() if now - inc["last_seen"] > INCIDENT_WINDOW]
    for key in closed:
        inc = incidents.pop(key)
        payload = to_json_payload(inc)
        r.rpush("soc_incidents", json.dumps(payload))
        r.rpush("soc_incidents_playbook", json.dumps(payload))
        save_to_postgres(payload)
        print("=" * 60)
        print("INCIDENT CLOSED -> pushed to soc_incidents")
        print(json.dumps(payload, indent=2))

def main():
    print("Processor started. Waiting for alerts...")
    while True:
        raw = r.lpop("wazuh_alerts")
        if raw is not None:
            alert = json.loads(raw)
            add_to_incident(alert)
        else:
            close_expired_incidents()
            time.sleep(2)

if __name__ == "__main__":
    main()
