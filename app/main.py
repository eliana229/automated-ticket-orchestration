from fastapi import FastAPI, Request
import redis
import json

app = FastAPI()
r = redis.Redis(host="redis", port=6379, decode_responses=True)

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/webhook/wazuh")
async def wazuh_webhook(request: Request):
    alert = await request.json()
    r.rpush("wazuh_alerts", json.dumps(alert))
    return {"received": True, "queue_length": r.llen("wazuh_alerts")}
