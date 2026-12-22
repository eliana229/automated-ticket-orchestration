import sys
import json
import traceback

try:
    import requests
    alert_file = sys.argv[1]
    hook_url = sys.argv[2]

    with open(alert_file) as f:
        alert_json = json.load(f)

    response = requests.post(hook_url, json=alert_json, timeout=5)

    with open("/tmp/custom-fastapi-debug.log", "a") as log:
        log.write(f"SUCCESS: status={response.status_code} body={response.text}\n")

except Exception:
    with open("/tmp/custom-fastapi-debug.log", "a") as log:
        log.write("ERROR:\n")
        log.write(traceback.format_exc())
        log.write("\n")

sys.exit(0)
