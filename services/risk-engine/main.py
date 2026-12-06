"""risk-engine: turns device posture + who is using the device into a risk score.

POST /risk/evaluate
  in:  {"device_id": "...", "user_id": "...", "username": "...", "request_id": "..."}
  out: {"device_id", "user_id", "risk_score" (0-100), "risk_level" (low|medium|high),
        "device_registered", "posture_score", "reasons": [...], "evaluated_at"}

Rules (highest wins):
  no device id sent               -> 90  no_device_id
  device not in device-registry   -> 80  unregistered_device
  device flagged compromised      -> 100 device_compromised
  device belongs to another user  -> 90  device_owner_mismatch
  otherwise                       -> 100 - posture_score
  device-registry unreachable     -> 100 device_registry_unavailable (fail closed)

Levels: < 30 low, 30-69 medium, >= 70 high. The OPA policy decides what each
level means for access.
"""

import json
import os
import sys
from datetime import datetime, timezone

import httpx
from fastapi import FastAPI
from pydantic import BaseModel

DEVICE_REGISTRY_URL = os.getenv("DEVICE_REGISTRY_URL", "http://device-registry:8004")
TIMEOUT = float(os.getenv("DEPENDENCY_TIMEOUT_SECONDS", "2"))

app = FastAPI(title="risk-engine")
_http = httpx.Client(timeout=TIMEOUT)


class EvalRequest(BaseModel):
    device_id: str | None = None
    user_id: str | None = None
    username: str | None = None
    request_id: str | None = None


def level(score: int) -> str:
    return "high" if score >= 70 else "medium" if score >= 30 else "low"


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/risk/evaluate")
def evaluate(req: EvalRequest):
    reasons, score, registered, posture = [], 0, False, 0
    if not req.device_id:
        score, reasons = 90, ["no_device_id"]
    else:
        try:
            r = _http.get(f"{DEVICE_REGISTRY_URL}/devices/{req.device_id}",
                          headers={"X-Request-ID": req.request_id or ""})
            if r.status_code == 404:
                score, reasons = 80, ["unregistered_device"]
            else:
                r.raise_for_status()
                dev = r.json()
                registered, posture = True, dev["posture_score"]
                score = 100 - posture
                if not dev["os_patched"]:
                    reasons.append("os_not_patched")
                if not dev["disk_encrypted"]:
                    reasons.append("disk_not_encrypted")
                if not dev["antivirus_running"]:
                    reasons.append("antivirus_not_running")
                if dev["compromised"]:
                    score = 100
                    reasons.append("device_compromised")
                if req.username and dev["owner"] != req.username:
                    score = max(score, 90)
                    reasons.append("device_owner_mismatch")
        except Exception as e:
            score, reasons = 100, [f"device_registry_unavailable: {type(e).__name__}"]

    out = {
        "device_id": req.device_id,
        "user_id": req.user_id,
        "risk_score": score,
        "risk_level": level(score),
        "device_registered": registered,
        "posture_score": posture,
        "reasons": reasons,
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
    }
    print(json.dumps({"event": "risk_evaluated", "request_id": req.request_id, **out}), file=sys.stdout,
          flush=True)
    return out
