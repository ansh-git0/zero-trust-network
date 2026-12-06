# Zero-trust access policy, evaluated by OPA for every request that
# authorization-api sends (input shape: see services/authorization-api/main.py).
#
# Query: POST /v1/data/ztna/authz/decision   {"input": {...}}
# Result: {"allow": bool, "reason": string, "step_up": bool}
#
# Order of checks (first match wins, default deny):
#   1. restricted resources (direct DB / SSH)   -> deny for everyone
#   2. resource not owned by any of the user's roles -> deny (least privilege)
#   3. high risk device (unknown, compromised, not the user's) -> deny
#   4. medium risk on a sensitive resource without MFA -> step-up (401)
#   5. otherwise allow
package ztna.authz

import rego.v1

# Which role may use which protected app. Least privilege: holding "admin"
# does not grant the developer API, holding "developer" does not grant admin.
route_roles := {
	"/employee/": {"employee"},
	"/developer/": {"developer"},
	"/admin/": {"admin"},
}

# Apps that count as sensitive: medium device risk needs step-up MFA here.
sensitive_routes := {"/developer/", "/admin/"}

# Never reachable through the app gateway, whatever the role (scenario 2).
# Database and SSH access go through separate break-glass procedures.
restricted_prefixes := {"/developer/db/", "/developer/ssh/", "/admin/db/", "/admin/ssh/"}

high_risk_threshold := 70

medium_risk_threshold := 30

path := input.request.path

route := r if {
	some r, _ in route_roles
	startswith(path, r)
}

restricted if {
	some p in restricted_prefixes
	startswith(path, p)
}

role_allowed if {
	some role in input.user.roles
	role in route_roles[route]
}

high_risk if input.risk.score >= high_risk_threshold

medium_risk if {
	input.risk.score >= medium_risk_threshold
	input.risk.score < high_risk_threshold
}

default decision := {"allow": false, "reason": "no_matching_rule", "step_up": false}

decision := {"allow": false, "reason": "restricted_resource", "step_up": false} if {
	restricted
} else := {"allow": false, "reason": "unknown_resource", "step_up": false} if {
	not route
} else := {"allow": false, "reason": "role_not_permitted", "step_up": false} if {
	not role_allowed
} else := {"allow": false, "reason": concat("", ["high_risk_device:", concat(",", input.risk.reasons)]), "step_up": false} if {
	high_risk
} else := {"allow": false, "reason": "step_up_mfa_required", "step_up": true} if {
	medium_risk
	route in sensitive_routes
	not input.auth.mfa
} else := {"allow": true, "reason": "policy_allow", "step_up": false}
