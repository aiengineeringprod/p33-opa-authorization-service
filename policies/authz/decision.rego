# Entry point. The API queries POST /v1/data/authz/decision with {"input": {...}}.
# It composes the four domain files and is deny-by-default: access requires at least one grant
# from roles.rego and zero denials from every other domain.
package authz.decision

import rego.v1

import data.authz.context
import data.authz.documents
import data.authz.roles
import data.authz.tenancy

policy_version := "2026.12.1"

# Denial codes in the order they are reported when several apply. Tenant isolation comes first.
precedence := [
	"tenant.unknown",
	"tenant.missing_scope",
	"tenant.cross_tenant",
	"context.mfa_required",
	"document.clearance_too_low",
	"document.legal_hold",
	"document.export_purpose",
]

deny_reasons := sort((tenancy.deny | documents.deny) | context.deny)

grants := sort(roles.grant)

default allow := false

allow if {
	count(deny_reasons) == 0
	count(grants) > 0
}

matched_rule := grants[0] if allow

matched_rule := [code | some code in precedence; code in deny_reasons][0] if {
	not allow
	count(deny_reasons) > 0
}

matched_rule := "default.no_grant" if {
	not allow
	count(deny_reasons) == 0
}

effect := "allow" if allow

effect := "deny" if not allow

policy_meta := {
	"policy_version": policy_version,
	"domains": ["tenancy", "roles", "documents", "context"],
	"default_effect": "deny",
	"role_actions": roles.role_actions,
	"known_tenants": sort(tenancy.known_tenants),
	"export_purpose_codes": sort(documents.export_purpose_codes),
	"step_up_actions": sort(context.step_up_actions),
}
