package ztna.authz_test

import rego.v1

import data.ztna.authz

mk(roles, path, score, mfa) := {
	"user": {"id": "u1", "username": "u", "roles": roles},
	"request": {"path": path, "method": "GET"},
	"device": {"id": "d1", "registered": true, "posture_score": 100 - score},
	"risk": {"score": score, "level": "x", "reasons": ["r"]},
	"auth": {"acr": "1", "mfa": mfa},
}

test_employee_portal_allowed if {
	authz.decision.allow with input as mk(["employee"], "/employee/health", 0, false)
}

test_employee_to_admin_denied if {
	d := authz.decision with input as mk(["employee"], "/admin/health", 0, false)
	not d.allow
	d.reason == "role_not_permitted"
}

test_admin_not_on_developer_api if {
	d := authz.decision with input as mk(["employee", "admin"], "/developer/", 0, false)
	d.reason == "role_not_permitted"
}

test_developer_db_restricted if {
	d := authz.decision with input as mk(["developer"], "/developer/db/query", 0, false)
	d.reason == "restricted_resource"
}

test_high_risk_denied if {
	d := authz.decision with input as mk(["employee"], "/employee/health", 90, false)
	not d.allow
	startswith(d.reason, "high_risk_device")
}

test_medium_risk_sensitive_step_up if {
	d := authz.decision with input as mk(["admin"], "/admin/", 40, false)
	d.step_up
}

test_medium_risk_sensitive_with_mfa_allowed if {
	authz.decision.allow with input as mk(["admin"], "/admin/", 40, true)
}

test_medium_risk_nonsensitive_allowed if {
	authz.decision.allow with input as mk(["employee"], "/employee/", 40, false)
}

test_unknown_route_denied if {
	d := authz.decision with input as mk(["admin"], "/secret/", 0, false)
	d.reason == "unknown_resource"
}

test_no_roles_denied if {
	not authz.decision.allow with input as mk([], "/employee/", 0, false)
}
