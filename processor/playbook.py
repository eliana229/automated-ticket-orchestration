import os
from dotenv import load_dotenv
load_dotenv()

import redis
import json
import subprocess
import threading
import base64
import paramiko
import psycopg2
from datetime import datetime, timezone

r = redis.Redis(host="localhost", port=6379, decode_responses=True)

BLOCK_DURATION = 600  # seconds (10 minutes)
RESPONSE_CATEGORIES = {"brute_force", "unauthorized_access"}
RESPONSE_RISKS = {"HIGH", "CRITICAL"}

WIN10_HOST = os.getenv("WIN10_HOST", "192.168.56.30")
WIN10_USER = "testuser"
WIN10_PASSWORD = os.getenv("WIN10_PASSWORD")
ISOLATE_MINUTES = 10

PG_CONFIG = dict(host="localhost", port=5432, dbname="soc_automation", user="soc", password=os.getenv("SOC_DB_PASSWORD"))

blocked_ips = {}  # srcip -> unblock timer
isolated_hosts = set()  # target_agent names currently isolated

def log_action(category, risk, target, action_type, duration_minutes=None, status="ACTION_TAKEN"):
    try:
        conn = psycopg2.connect(**PG_CONFIG)
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO response_actions (category, risk, target, action_type, duration_minutes, status) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (category, risk, target, action_type, duration_minutes, status)
        )
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"[DB LOG FAILED] {action_type} on {target}: {e}")

def block_ip(ip, category=None, risk=None):
    if ip in blocked_ips:
        print(f"[ALREADY BLOCKED] {ip}")
        return
    try:
        subprocess.run(
            ["sudo", "/usr/sbin/iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
            check=True
        )
        print(f"[BLOCKED] {ip} for {BLOCK_DURATION}s")
        log_action(category, risk, ip, "ip_block", duration_minutes=BLOCK_DURATION // 60)
        timer = threading.Timer(BLOCK_DURATION, unblock_ip, args=[ip])
        timer.daemon = True
        timer.start()
        blocked_ips[ip] = timer
    except subprocess.CalledProcessError as e:
        print(f"[BLOCK FAILED] {ip}: {e}")

def unblock_ip(ip):
    try:
        subprocess.run(
            ["sudo", "/usr/sbin/iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
            check=True
        )
        print(f"[UNBLOCKED] {ip}")
        log_action(None, None, ip, "ip_unblock", status="EXPIRED")
    except subprocess.CalledProcessError as e:
        print(f"[UNBLOCK FAILED] {ip}: {e}")
    finally:
        blocked_ips.pop(ip, None)

def isolate_windows10(target_agent, category=None, risk=None):
    if target_agent in isolated_hosts:
        print(f"[ALREADY ISOLATED] {target_agent}")
        return
    isolated_hosts.add(target_agent)

    ps_script = (
        "$adapter = (Get-NetAdapter | Select-Object -First 1).Name; "
        "$action = New-ScheduledTaskAction -Execute 'powershell.exe' "
        "-Argument \"-Command Enable-NetAdapter -Name '$adapter' -Confirm:`$false\"; "
        f"$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes({ISOLATE_MINUTES}); "
        "Register-ScheduledTask -TaskName 'SOC_ReEnableNetAdapter' -Action $action -Trigger $trigger "
        "-User 'SYSTEM' -RunLevel Highest -Force | Out-Null; "
        "Disable-NetAdapter -Name $adapter -Confirm:$false"
    )
    encoded = base64.b64encode(ps_script.encode("utf-16-le")).decode()
    remote_cmd = f"powershell.exe -NoProfile -NonInteractive -EncodedCommand {encoded}"

    client = None
    try:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(WIN10_HOST, username=WIN10_USER, password=WIN10_PASSWORD, timeout=10)
        print(f"[ISOLATING] {target_agent} ({WIN10_HOST}) for {ISOLATE_MINUTES} min")
        stdin, stdout, stderr = client.exec_command(remote_cmd, timeout=10)
        try:
            stdout.channel.recv_exit_status()
        except Exception:
            pass  # expected: connection drops once the adapter goes down
        print(f"[ISOLATED] {target_agent} - network adapter disabled, auto re-enable scheduled")
        log_action(category, risk, target_agent, "network_isolate", duration_minutes=ISOLATE_MINUTES)
    except Exception as e:
        print(f"[ISOLATION RESULT] {target_agent}: {e} (connection drop here is expected/normal)")
        log_action(category, risk, target_agent, "network_isolate", duration_minutes=ISOLATE_MINUTES)
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass
        def mark_reenabled():
            isolated_hosts.discard(target_agent)
            log_action(category, risk, target_agent, "network_reenable", status="EXPIRED")
        threading.Timer(ISOLATE_MINUTES * 60 + 30, mark_reenabled).start()

def handle_incident(incident):
    category = incident.get("category")
    risk = incident.get("risk")
    srcip = incident.get("srcip")
    target_agent = incident.get("target_agent")

    if category == "ransomware" and risk == "CRITICAL":
        print(f"[RESPONSE TRIGGERED] {category}/{risk} on {target_agent}")
        isolate_windows10(target_agent, category=category, risk=risk)
    elif category in RESPONSE_CATEGORIES and risk in RESPONSE_RISKS:
        print(f"[RESPONSE TRIGGERED] {category}/{risk} from {srcip}")
        block_ip(srcip, category=category, risk=risk)
    else:
        print(f"[NO ACTION] {category}/{risk} from {srcip}")

def main():
    print("Playbook started. Waiting for incidents...")
    while True:
        _, raw = r.blpop("soc_incidents_playbook")
        incident = json.loads(raw)
        handle_incident(incident)

if __name__ == "__main__":
    main()
