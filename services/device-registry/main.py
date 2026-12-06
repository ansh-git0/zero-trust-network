"""device-registry: inventory of known devices and their security posture.

Stored in Postgres (table `devices`, created on first use). Lab devices are
seeded so the attack scenarios have something to work with.

Posture score (0-100): os_patched 40 + disk_encrypted 30 + antivirus_running 30.
A device flagged `compromised` scores 0 regardless.

Lab simplification: the client names its device with an X-Device-ID header.
In production that identity would come from a device certificate (mTLS) or
an MDM agent, not from a header the client controls.
"""

import os
import threading
from datetime import datetime, timezone

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

PG = {
    "host": os.getenv("POSTGRES_HOST", "postgres"),
    "port": os.getenv("POSTGRES_PORT", "5432"),
    "dbname": os.getenv("POSTGRES_DB", "ztna"),
    "user": os.getenv("POSTGRES_USER", "ztna_user"),
    "password": os.getenv("POSTGRES_PASSWORD", ""),
}

# device_id: (owner, os_patched, disk_encrypted, antivirus_running)
SEED = {
    "laptop-alice-01": ("alice", True, True, True),
    "laptop-dave-01": ("dave", True, True, True),
    "laptop-dave-02": ("dave", False, True, True),   # missing OS patches -> medium risk
    "laptop-adam-01": ("adam", True, True, True),
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    device_id         TEXT PRIMARY KEY,
    owner             TEXT NOT NULL,
    os_patched        BOOLEAN NOT NULL DEFAULT false,
    disk_encrypted    BOOLEAN NOT NULL DEFAULT false,
    antivirus_running BOOLEAN NOT NULL DEFAULT false,
    compromised       BOOLEAN NOT NULL DEFAULT false,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
"""

app = FastAPI(title="device-registry")
_lock = threading.Lock()
_conn = None


def conn():
    global _conn
    if _conn is None or _conn.closed:
        c = psycopg.connect(**PG, connect_timeout=3, autocommit=True, row_factory=dict_row)
        c.execute(SCHEMA)
        for dev, (owner, p, e, a) in SEED.items():
            c.execute(
                "INSERT INTO devices (device_id, owner, os_patched, disk_encrypted, antivirus_running)"
                " VALUES (%s,%s,%s,%s,%s) ON CONFLICT (device_id) DO NOTHING",
                (dev, owner, p, e, a))
        _conn = c
    return _conn


def query(sql, args=()):
    global _conn
    with _lock:
        try:
            return conn().execute(sql, args).fetchall()
        except psycopg.OperationalError:
            _conn = None  # reconnect once
            return conn().execute(sql, args).fetchall()


def with_posture(row: dict) -> dict:
    score = 0 if row["compromised"] else (
        40 * row["os_patched"] + 30 * row["disk_encrypted"] + 30 * row["antivirus_running"])
    out = dict(row)
    out["posture_score"] = score
    out["updated_at"] = row["updated_at"].isoformat()
    return out


class Posture(BaseModel):
    owner: str
    os_patched: bool = True
    disk_encrypted: bool = True
    antivirus_running: bool = True
    compromised: bool = False


@app.get("/health")
def health():
    try:
        query("SELECT 1 AS ok")
    except Exception as e:
        raise HTTPException(503, detail={"error": f"database unavailable: {e}", "code": "db_down"})
    return {"status": "ok"}


@app.get("/devices")
def list_devices():
    return [with_posture(r) for r in query("SELECT * FROM devices ORDER BY device_id")]


@app.get("/devices/{device_id}")
def get_device(device_id: str):
    rows = query("SELECT * FROM devices WHERE device_id = %s", (device_id,))
    if not rows:
        raise HTTPException(404, detail={"error": "device not registered", "code": "unknown_device"})
    return with_posture(rows[0])


@app.put("/devices/{device_id}")
def upsert_device(device_id: str, p: Posture):
    query(
        "INSERT INTO devices (device_id, owner, os_patched, disk_encrypted, antivirus_running, compromised)"
        " VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (device_id) DO UPDATE SET owner=EXCLUDED.owner,"
        " os_patched=EXCLUDED.os_patched, disk_encrypted=EXCLUDED.disk_encrypted,"
        " antivirus_running=EXCLUDED.antivirus_running, compromised=EXCLUDED.compromised, updated_at=now()"
        " RETURNING *",
        (device_id, p.owner, p.os_patched, p.disk_encrypted, p.antivirus_running, p.compromised))
    return get_device(device_id)


@app.post("/devices/{device_id}/compromise")
def compromise(device_id: str):
    """Simulate an EDR alert: the device is flagged compromised (scenario 3)."""
    get_device(device_id)
    query("UPDATE devices SET compromised = true, updated_at = now() WHERE device_id = %s RETURNING *",
          (device_id,))
    return get_device(device_id)


@app.post("/devices/{device_id}/reset")
def reset(device_id: str):
    """Put a seeded lab device back to its original posture."""
    if device_id not in SEED:
        raise HTTPException(404, detail={"error": "not a seeded lab device", "code": "unknown_device"})
    owner, p, e, a = SEED[device_id]
    return upsert_device(device_id, Posture(owner=owner, os_patched=p, disk_encrypted=e,
                                            antivirus_running=a, compromised=False))
