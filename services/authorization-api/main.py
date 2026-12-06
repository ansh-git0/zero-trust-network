"""authorization-api: the policy decision point behind the NGINX gateway.

NGINX calls GET /authorize via auth_request for every protected request and
only looks at the status code:
  200 -> allow (identity headers below are copied to the upstream app)
  401 -> authentication failed (missing / malformed / expired / forged token,
         or step-up MFA required)
  403 -> authenticated, but policy says no

Per request this service, on its own (design option 1 in docs/HANDOFF.md):
  1. validates the Keycloak JWT from the Authorization header (signature via
     Keycloak's JWKS, issuer, expiry, client)
  2. reads the user's realm roles from the token
  3. asks risk-engine for the device/risk picture of X-Device-ID
  4. asks OPA for the decision
  5. writes the decision to Postgres access_log and to stdout as JSON

Every dependency failure denies (fail closed).
"""

import json
import logging
import os
import sys
import threading
from datetime import datetime, timezone

import httpx
import jwt
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

KEYCLOAK_ISSUER = os.getenv("KEYCLOAK_ISSUER", "http://localhost:8080/realms/ztna")
KEYCLOAK_JWKS_URL = os.getenv(
    "KEYCLOAK_JWKS_URL", "http://keycloak:8080/realms/ztna/protocol/openid-connect/certs"
)
KEYCLOAK_CLIENT_ID = os.getenv("KEYCLOAK_CLIENT_ID", "ztna-cli")
OPA_URL = os.getenv("OPA_URL", "http://opa:8181")
OPA_DECISION_PATH = os.getenv("OPA_DECISION_PATH", "/v1/data/ztna/authz/decision")
RISK_ENGINE_URL = os.getenv("RISK_ENGINE_URL", "http://risk-engine:8005")
MFA_ACR_VALUES = {v.strip() for v in os.getenv("MFA_ACR_VALUES", "2,mfa").split(",") if v.strip()}
KNOWN_ROLES = {"employee", "developer", "admin"}
HTTP_TIMEOUT = float(os.getenv("DEPENDENCY_TIMEOUT_SECONDS", "2"))

PG = {
    "host": os.getenv("POSTGRES_HOST", "postgres"),
    "port": os.getenv("POSTGRES_PORT", "5432"),
    "dbname": os.getenv("POSTGRES_DB", "ztna"),
    "user": os.getenv("POSTGRES_USER", "ztna_user"),
    "password": os.getenv("POSTGRES_PASSWORD", ""),
}

log = logging.getLogger("authorization-api")
logging.basicConfig(stream=sys.stdout, level=os.getenv("LOG_LEVEL", "info").upper(), format="%(message)s")

app = FastAPI(title="authorization-api")
_jwks = jwt.PyJWKClient(KEYCLOAK_JWKS_URL, cache_keys=True, lifespan=300, timeout=HTTP_TIMEOUT)
_http = httpx.Client(timeout=HTTP_TIMEOUT)


class AuthError(Exception):
    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code
        self.detail = detail


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------- token check
def validate_token(auth_header: str | None) -> dict:
    if not auth_header:
        raise AuthError("token_missing", "no Authorization header")
    scheme, _, token = auth_header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise AuthError("token_malformed", "Authorization header is not 'Bearer <token>'")
    token = token.strip()
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as e:
        raise AuthError("token_malformed", f"not a JWT: {e}")
    if header.get("alg") != "RS256":
        raise AuthError("token_bad_alg", f"alg {header.get('alg')!r} not accepted")
    try:
        key = _jwks.get_signing_key_from_jwt(token).key
    except jwt.PyJWKClientConnectionError as e:
        raise AuthError("idp_unavailable", f"cannot fetch Keycloak JWKS: {e}")
    except jwt.PyJWTError as e:
        raise AuthError("token_unknown_key", f"token not signed by a Keycloak key: {e}")
    try:
        claims = jwt.decode(
            token,
            key,
            algorithms=["RS256"],
            issuer=KEYCLOAK_ISSUER,
            options={"require": ["exp", "iat", "iss", "sub"], "verify_aud": False},
        )
    except jwt.ExpiredSignatureError:
        raise AuthError("token_expired", "token has expired")
    except jwt.InvalidSignatureError:
        raise AuthError("token_bad_signature", "signature does not verify")
    except jwt.InvalidIssuerError:
        raise AuthError("token_bad_issuer", "token issued by someone else")
    except jwt.PyJWTError as e:
        raise AuthError("token_invalid", str(e))
    if claims.get("azp") != KEYCLOAK_CLIENT_ID:
        raise AuthError("token_wrong_client", f"token was issued to {claims.get('azp')!r}")
    if claims.get("typ", "Bearer") != "Bearer":
        raise AuthError("token_wrong_type", f"token type {claims.get('typ')!r} is not an access token")
    return claims


# ---------------------------------------------------------------- dependencies
def evaluate_risk(device_id: str | None, user: dict, request_id: str) -> dict:
    try:
        r = _http.post(
            f"{RISK_ENGINE_URL}/risk/evaluate",
            json={"device_id": device_id, "user_id": user["id"], "username": user["username"],
                  "request_id": request_id},
            headers={"X-Request-ID": request_id},
        )
        r.raise_for_status()
        return r.json()
    except Exception as e:  # fail closed: unknown risk is maximum risk
        return {"device_id": device_id, "risk_score": 100, "risk_level": "high",
                "device_registered": False, "posture_score": 0,
                "reasons": [f"risk_engine_unavailable: {type(e).__name__}"]}


def ask_opa(opa_input: dict) -> dict:
    try:
        r = _http.post(f"{OPA_URL}{OPA_DECISION_PATH}", json={"input": opa_input})
        r.raise_for_status()
        result = r.json().get("result")
        if not isinstance(result, dict) or "allow" not in result:
            return {"allow": False, "reason": "opa_no_decision"}
        return result
    except Exception as e:
        return {"allow": False, "reason": f"opa_unavailable: {type(e).__name__}"}


_pg_lock = threading.Lock()
_pg_conn = None


def record(request_id, user_id, device_id, resource, decision, reason):
    """Best effort: a logging failure must never turn a deny into an allow (or block an allow)."""
    global _pg_conn
    try:
        import psycopg
        with _pg_lock:
            if _pg_conn is None or _pg_conn.closed:
                _pg_conn = psycopg.connect(**PG, connect_timeout=2, autocommit=True)
            _pg_conn.execute(
                "INSERT INTO access_log (request_id, user_id, device_id, resource, decision, reason)"
                " VALUES (%s, %s, %s, %s, %s, %s)",
                (request_id, user_id, device_id, resource, decision, reason[:500]),
            )
    except Exception as e:
        _pg_conn = None
        log.warning(json.dumps({"time": now_iso(), "event": "access_log_write_failed", "error": str(e)}))


# ---------------------------------------------------------------- endpoints
@app.get("/health")
def health():
    return {"status": "ok"}


@app.api_route("/authorize", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
def authorize(request: Request):
    h = request.headers
    request_id = h.get("x-request-id") or "missing-request-id"
    path = (h.get("x-original-uri") or "/").split("?", 1)[0]
    method = (h.get("x-original-method") or "GET").upper()
    device_id = (h.get("x-device-id") or "").strip() or None

    def finish(status, decision, reason, user_id=None, extra=None, headers=None):
        entry = {"time": now_iso(), "request_id": request_id, "user_id": user_id,
                 "device_id": device_id, "resource": path, "method": method,
                 "decision": decision, "reason": reason}
        if extra:
            entry.update(extra)
        log.info(json.dumps(entry))
        record(request_id, user_id, device_id, path, decision, reason)
        hdrs = {"X-Authz-Reason": reason, "X-Request-ID": request_id}
        hdrs.update(headers or {})
        if status == 200:
            return Response(status_code=200, headers=hdrs)
        return JSONResponse(status_code=status, headers=hdrs,
                            content={"error": reason, "code": decision, "request_id": request_id})

    # 1. authentication
    try:
        claims = validate_token(h.get("authorization"))
    except AuthError as e:
        status = 403 if e.code == "idp_unavailable" else 401
        return finish(status, "deny", e.code, extra={"detail": e.detail},
                      headers={"WWW-Authenticate": f'Bearer error="invalid_token", error_description="{e.code}"'})

    roles = sorted(set(claims.get("realm_access", {}).get("roles", [])) & KNOWN_ROLES)
    user = {"id": claims["sub"], "username": claims.get("preferred_username", claims["sub"]),
            "roles": roles}
    acr = str(claims.get("acr", ""))

    # 2. device posture + risk
    risk = evaluate_risk(device_id, user, request_id)

    # 3. policy
    opa_input = {
        "user": user,
        "request": {"path": path, "method": method},
        "device": {"id": device_id, "registered": bool(risk.get("device_registered")),
                   "posture_score": risk.get("posture_score", 0)},
        "risk": {"score": risk.get("risk_score", 100), "level": risk.get("risk_level", "high"),
                 "reasons": risk.get("reasons", [])},
        "auth": {"acr": acr, "mfa": acr in MFA_ACR_VALUES},
    }
    decision = ask_opa(opa_input)
    extra = {"username": user["username"], "roles": roles, "risk_score": opa_input["risk"]["score"],
             "risk_reasons": opa_input["risk"]["reasons"]}

    if decision.get("allow") is True:
        return finish(200, "allow", decision.get("reason", "policy_allow"), user["id"], extra, {
            "X-User-ID": user["id"],
            "X-User-Name": user["username"],
            "X-User-Roles": ",".join(roles),
            "X-Device-ID": device_id or "",
            "X-Risk-Score": str(opa_input["risk"]["score"]),
        })
    reason = decision.get("reason", "policy_deny")
    if decision.get("step_up"):
        return finish(401, "deny", reason, user["id"], extra, {
            "WWW-Authenticate": 'Bearer error="insufficient_user_authentication", acr_values="2"',
            "X-User-Name": user["username"], "X-User-Roles": ",".join(roles)})
    return finish(403, "deny", reason, user["id"], extra,
                  {"X-User-Name": user["username"], "X-User-Roles": ",".join(roles)})
