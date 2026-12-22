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

## Setup & Running the Project

> **This is a lab project, not a one-click install.** It needs the four VMs described in [Lab environment](#lab-environment): a Wazuh manager, the SOC server, a Windows 10 endpoint and a Kali attacker, all on an isolated host-only network. The step-by-step build is documented in `docs/` (start with `Project_Full_Log_AR_EN.docx` and `Network_Setup_Record_AR_EN.docx`). Never run the attack scenarios against machines or networks you don't own.

### 1. Requirements

On the **SOC server** VM:

- Docker and Docker Compose
- Python 3.12 or newer
- About 8 GB of RAM for the containers (TheHive, Cortex, Cassandra and Elasticsearch are memory-hungry)

Separately:

- A **Wazuh manager on its own VM** (Wazuh 4.14 was used), with agents installed on the endpoints you want to monitor

The commands below assume the repository is cloned to `/home/soc/soc-automation` and run as a user named `soc`, which is what the systemd unit files expect. If you use a different path or user, edit the files in `systemd/` to match.

```bash
git clone https://github.com/eliana229/automated-ticket-orchestration.git /home/soc/soc-automation
cd /home/soc/soc-automation
```

### 2. Configure environment variables

```bash
cp .env.example .env
nano .env
```

| Variable | What to put |
|---|---|
| `SOC_DB_PASSWORD` | Password for the `soc` PostgreSQL user (choose one) |
| `WIN10_PASSWORD` | Password of the local Windows 10 account the playbook uses for isolation |
| `WIN10_HOST` | IP of the Windows 10 endpoint (default `192.168.56.30`) |
| `THEHIVE_API_KEY` | API key of a TheHive *service* user (create it in TheHive after step 3) |
| `THEHIVE_URL` | TheHive address, for example `http://localhost:9000` |
| `GRAFANA_ADMIN_PASSWORD` | Password for Grafana's `admin` account (choose one) |
| `THEHIVE_SECRET_KEY` | Secret key TheHive uses to sign sessions: a long random string, for example from `openssl rand -hex 32` |
| `CORTEX_SECRET_KEY` | Secret key Cortex uses to sign sessions: another long random string, different from TheHive's |
| `CORTEX_API_KEY` | API key of a Cortex user, which TheHive uses to call Cortex (create it in Cortex after step 3, then restart TheHive) |

`.env` is in `.gitignore`. Never commit it.

### 3. Start the services

TheHive and Cortex are configured by `thehive/application.conf` and `cortex/application.conf`. Their secrets come from `.env` (see step 2), so the files themselves contain no keys.

One mounted path is **not included in this repository**. Create it before starting the stack:

- `cortex-analyzers/analyzers/`: the Cortex analyzers, from the [Cortex-Analyzers](https://github.com/TheHive-Project/Cortex-Analyzers) project

Then start everything:

```bash
docker compose up -d     # or: docker-compose up -d
docker compose ps
```

This starts `redis`, `api` (the FastAPI webhook on port 8000), `postgres`, `thehive` (port 9000), `cortex` (port 9001) and `grafana` (port 3000), plus `cassandra` and `elasticsearch` as TheHive's storage backends.

Check the webhook is up with `curl http://localhost:8000/health`.

### 4. Create the database tables

```bash
docker exec -i soc-postgres psql -U soc -d soc_automation < db/schema.sql
```

This creates the `incidents` table (written by `processor.py`, read by Grafana) and the `response_actions` table (written by `playbook.py`).

### 5. Install the Python processors

```bash
cd processor
python3 -m venv venv
source venv/bin/activate
pip install -r ../requirements.txt
deactivate
cd ..
```

### 6. Install the systemd services

```bash
sudo cp systemd/*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now soc-processor.service soc-thehive-integration.service soc-playbook.service
systemctl status soc-processor.service
```

| Service | Runs |
|---|---|
| `soc-processor` | `processor.py`: groups alerts by source IP in 60-second windows, classifies risk, stores incidents |
| `soc-thehive-integration` | `thehive_integration.py`: turns incidents into TheHive cases and runs the AbuseIPDB analyzer |
| `soc-playbook` | `playbook.py`: automated response for high-risk brute-force and unauthorized-access incidents |

Follow the logs with `journalctl -u soc-processor -f`.

### 7. Configure the Wazuh manager

On the **Wazuh manager** VM, from a copy of this repository:

```bash
# Custom detection rules
sudo cp wazuh/local_rules.xml /var/ossec/etc/rules/local_rules.xml

# Custom decoder for the port-scan watcher (rule 100100 depends on it)
sudo cp wazuh/decoders/local_decoder.xml /var/ossec/etc/decoders/local_decoder.xml

# Custom integration: install it twice, with and without the .py extension
sudo cp wazuh/integrations/custom-fastapi-webhook.py /var/ossec/integrations/custom-fastapi-webhook.py
sudo cp wazuh/integrations/custom-fastapi-webhook.py /var/ossec/integrations/custom-fastapi-webhook
sudo chmod +x /var/ossec/integrations/custom-fastapi-webhook
sudo chown root:wazuh /var/ossec/integrations/custom-fastapi-webhook*
```

Add this block inside `<ossec_config>` in `/var/ossec/etc/ossec.conf`, replacing `192.168.56.20` with your SOC server's IP:

```xml
<integration>
  <name>custom-fastapi-webhook.py</name>
  <api_key>http://192.168.56.20:8000/webhook/wazuh</api_key>
  <level>5</level>
  <alert_format>json</alert_format>
</integration>
```

> The webhook URL goes in `<api_key>`, not `<hook_url>`. With custom integrations in this Wazuh version, only `<api_key>` is passed to the script (as `argv[2]`). See `docs/Problem_Discovery_Fix_AR_EN.docx` for how this was found.

Then restart the manager:

```bash
sudo systemctl restart wazuh-manager
```

The integration logs every delivery to `/tmp/custom-fastapi-debug.log` on the Wazuh manager.

### 8. Optional: port-scan detection

The port-scan scenario also needs Snort (with `sfportscan`) on the SOC server, and `portscan-watcher/watcher.py` running to forward its log to syslog for Wazuh. On the Wazuh side, the `portscan-monitor` decoder from step 7 parses these messages and rule `100100` raises the alert. See `docs/File3_Snort_PortScan.docx`.

## Repository contents

| Path | What it is |
|---|---|
| `app/` | FastAPI webhook that receives Wazuh alerts and queues them in Redis |
| `processor/` | `processor.py`, `thehive_integration.py` and `playbook.py` |
| `db/schema.sql` | PostgreSQL tables |
| `wazuh/` | Custom rules, decoder and integration script for the Wazuh manager |
| `systemd/` | Service units for the three processors |
| `portscan-watcher/` | Forwards Snort port-scan alerts to syslog for Wazuh |
| `docker-compose.yml` | Redis, FastAPI, PostgreSQL, TheHive, Cortex and Grafana |
| `requirements.txt` | Python dependencies for `processor/` |
| `.env.example` | Template for the secrets and settings in `.env` |
| `index.html`, `index-ar.html`, `assets/` | Project landing page in English (default on GitHub Pages) and Arabic, with a shared stylesheet |
| `docs/` | Project report chapters, phase-by-phase build logs, test reports, and screenshot archives (Arabic + English) |

Good starting points in `docs/`:

- `The_Idea_In_Short.docx`: one-page summary
- `SOC_FYP_Chapters_1-4.docx`: report chapters
- `Project_Full_Story.pdf`: the full story of the build
- `FYP_Final_Comprehensive_Test_Report_5_Scenarios.pdf`: final test results

## Security note

This is a lab built on an isolated network. API keys and passwords that appeared in the build logs and screenshots were **redacted** before publishing (`<THEHIVE_API_KEY>`, `<POSTGRES_PASSWORD>`, etc.). If you reproduce this setup, generate your own credentials.
