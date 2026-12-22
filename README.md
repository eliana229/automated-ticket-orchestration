# Automated Ticket Orchestration

**Final Year Project · SOC Automation Lab**

An end-to-end, zero-touch Security Operations Center pipeline: from the moment an attack hits a monitored machine to a fully populated incident case in TheHive, enriched with threat intelligence, with no human steps in between.

🌐 **Landing page:** https://eliana229.github.io/automated-ticket-orchestration/

## Pipeline

```
Kali (attacker) → Wazuh Agent → Wazuh Manager (decoder/rule) → Alert
   → Custom integration script → FastAPI webhook → Redis "wazuh_alerts"
   → processor.py (consume · group by IP in 60s windows · classify · filter)
       → PostgreSQL (storage) → Grafana (dashboard)
       → Redis "soc_incidents" → thehive_integration.py
           → TheHive Case → Cortex + AbuseIPDB (automatic IP reputation)
```

## Lab environment

Four VMware VMs on an isolated host-only network (VMnet2, `192.168.56.0/24`):

| VM | IP | Role |
|---|---|---|
| wazuh | 192.168.56.10 | Wazuh 4.14 Manager + Indexer + Dashboard |
| soc server | 192.168.56.20 | Docker: FastAPI, Redis, PostgreSQL, TheHive, Cortex, Grafana, Snort |
| Windows10 | 192.168.56.30 | Monitored endpoint (Wazuh agent) |
| Kali | 192.168.56.40 | Attacker |

## Tech stack

Wazuh · FastAPI · Redis · Python · PostgreSQL · Grafana · TheHive 5 · Cortex · AbuseIPDB · Snort (sfportscan) · Docker Compose · systemd

## Scenarios tested

- SSH brute force (hydra)
- Port scanning (nmap → Snort → `watcher.py` → Wazuh)
- File Integrity Monitoring
- Ransomware simulation
- Unauthorized access

## Repository contents

| Path | What it is |
|---|---|
| `index.html` | Bilingual (Arabic / English) project landing page, served with GitHub Pages |
| `docs/` | Project report chapters, phase-by-phase build logs, test reports, and screenshot archives (Arabic + English) |

Good starting points in `docs/`:

- `The idea in short.docx`: one-page summary
- `SOC_FYP_Chapters_1-4.docx`: report chapters
- `Project_Full_Story.pdf`: the full story of the build
- `FYP Final Comprehensive Test Report (5 Scenarios) - التقرير الشامل النهائي.pdf`: final test results

## Security note

This is a lab built on an isolated network. API keys and passwords that appeared in the build logs and screenshots were **redacted** before publishing (`<THEHIVE_API_KEY>`, `<POSTGRES_PASSWORD>`, etc.). If you reproduce this setup, generate your own credentials.
