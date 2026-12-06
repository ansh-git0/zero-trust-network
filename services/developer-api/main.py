from fastapi import FastAPI
from datetime import datetime, timezone

app = FastAPI(title="developer-api")

@app.get("/health")
def health():
    return {"status": "ok"}

@app.get("/")
def root():
    return {
        "service": "developer-api",
        "message": "Developer API reached successfully.",
        "time": datetime.now(timezone.utc).isoformat(),
    }

# Deliberately sensitive endpoints for attack scenario 2. The OPA policy marks
# /developer/db/ and /developer/ssh/ as restricted, so the gateway must never
# let a request reach these. If one ever answers, the policy is broken.
@app.get("/db/query")
def db_query():
    return {"service": "developer-api", "resource": "db", "warning": "restricted resource reached"}

@app.get("/ssh/session")
def ssh_session():
    return {"service": "developer-api", "resource": "ssh", "warning": "restricted resource reached"}
