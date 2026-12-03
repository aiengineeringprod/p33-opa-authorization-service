# Rego unit tests. Run with: opa test policies/authz policies/tests -v
package authz.decision_test

import rego.v1

import data.authz.decision

base_input := {
	"subject": {
		"tenant_id": "learning-lab",
		"caller_id": "analyst-1",
		"roles": ["analyst"],
		"clearance": "confidential",
		"mfa": false,
	},
	"action": "document.read",
	"resource": {
		"type": "document",
		"id": "DOC-1",
		"tenant_id": "learning-lab",
		"classification": "internal",
		"legal_hold": false,
	},
	"context": {"purpose_code": "support", "purpose": "Support review"},
}

with_action(action) := object.union(base_input, {"action": action})

# ---- Deny by default ----

test_empty_input_is_denied_with_default_reason if {
	res := decision with input as {}
	not res.allow
	res.effect == "deny"
	res.matched_rule == "tenant.unknown"
}

test_no_roles_denies_with_no_grant if {
	inp := object.union(base_input, {"subject": object.union(base_input.subject, {"roles": []})})
	res := decision with input as inp
	not res.allow
	res.matched_rule == "default.no_grant"
}

test_viewer_cannot_write if {
	inp := object.union(base_input, {
		"action": "document.write",
		"subject": object.union(base_input.subject, {"roles": ["viewer"]}),
	})
	res := decision with input as inp
	not res.allow
	res.matched_rule == "default.no_grant"
}

test_unknown_action_is_denied_for_every_role if {
	inp := with_action("document.delete")
	res := decision with input as inp
	not res.allow
}

test_unknown_role_grants_nothing if {
	inp := object.union(base_input, {"subject": object.union(base_input.subject, {"roles": ["superuser"]})})
	res := decision with input as inp
	not res.allow
}

# ---- Allowed paths ----

test_analyst_can_read_internal_document if {
	res := decision with input as base_input
	res.allow
	res.matched_rule == "role.analyst.document.read"
}

test_editor_can_write_when_not_on_hold if {
	inp := object.union(base_input, {
		"action": "document.write",
		"subject": object.union(base_input.subject, {"roles": ["editor"]}),
	})
	res := decision with input as inp
	res.allow
}

test_audit_export_is_allowed_for_analyst if {
	inp := object.union(base_input, {
		"action": "document.export",
		"context": {"purpose_code": "audit", "purpose": "Quarterly audit"},
	})
	res := decision with input as inp
	res.allow
	res.matched_rule == "role.analyst.document.export"
}

test_policy_admin_with_mfa_can_publish if {
	inp := object.union(base_input, {
		"action": "policy.publish",
		"subject": {"tenant_id": "learning-lab", "caller_id": "admin", "roles": ["policy_admin"], "clearance": "restricted", "mfa": true},
	})
	res := decision with input as inp
	res.allow
}

# ---- Tenant isolation ----

test_cross_tenant_read_is_denied_even_with_matching_role if {
	inp := object.union(base_input, {"resource": object.union(base_input.resource, {"tenant_id": "partner-tenant"})})
	res := decision with input as inp
	not res.allow
	res.matched_rule == "tenant.cross_tenant"
	"tenant.cross_tenant" in res.deny_reasons
}

test_cross_tenant_policy_publish_is_denied_for_admin_with_mfa if {
	inp := {
		"subject": {"tenant_id": "learning-lab", "caller_id": "admin", "roles": ["policy_admin"], "clearance": "restricted", "mfa": true},
		"action": "policy.publish",
		"resource": {"type": "policy", "id": "bundle", "tenant_id": "partner-tenant", "classification": "internal", "legal_hold": false},
		"context": {"purpose_code": "support", "purpose": "Publish bundle"},
	}
	res := decision with input as inp
	not res.allow
	res.matched_rule == "tenant.cross_tenant"
}

test_missing_resource_tenant_is_denied if {
	inp := json.remove(base_input, ["resource/tenant_id"])
	res := decision with input as inp
	not res.allow
	res.matched_rule == "tenant.missing_scope"
}

test_unknown_subject_tenant_is_denied_even_when_resource_matches if {
	inp := object.union(base_input, {
		"subject": object.union(base_input.subject, {"tenant_id": "rogue"}),
		"resource": object.union(base_input.resource, {"tenant_id": "rogue"}),
	})
	res := decision with input as inp
	not res.allow
	res.matched_rule == "tenant.unknown"
}

# ---- Attribute and context denials ----

test_clearance_below_classification_is_denied if {
	inp := object.union(base_input, {
		"subject": object.union(base_input.subject, {"clearance": "internal"}),
		"resource": object.union(base_input.resource, {"classification": "confidential"}),
	})
	res := decision with input as inp
	not res.allow
	res.matched_rule == "document.clearance_too_low"
}

test_export_without_approved_purpose_is_denied if {
	inp := object.union(base_input, {
		"action": "document.export",
		"context": {"purpose_code": "analytics", "purpose": "Dashboard"},
	})
	res := decision with input as inp
	not res.allow
	res.matched_rule == "document.export_purpose"
}

test_legal_hold_blocks_write if {
	inp := object.union(base_input, {
		"action": "document.write",
		"subject": object.union(base_input.subject, {"roles": ["editor"]}),
		"resource": object.union(base_input.resource, {"legal_hold": true}),
	})
	res := decision with input as inp
	not res.allow
	res.matched_rule == "document.legal_hold"
}

test_legal_hold_does_not_block_read if {
	inp := object.union(base_input, {"resource": object.union(base_input.resource, {"legal_hold": true})})
	res := decision with input as inp
	res.allow
}

test_policy_publish_without_mfa_needs_step_up if {
	inp := {
		"subject": {"tenant_id": "learning-lab", "caller_id": "admin", "roles": ["policy_admin"], "clearance": "restricted", "mfa": false},
		"action": "policy.publish",
		"resource": {"type": "policy", "id": "bundle", "tenant_id": "learning-lab", "classification": "internal", "legal_hold": false},
		"context": {"purpose_code": "support", "purpose": "Publish bundle"},
	}
	res := decision with input as inp
	not res.allow
	res.matched_rule == "context.mfa_required"
}

test_restricted_data_without_mfa_is_denied if {
	inp := object.union(base_input, {
		"subject": object.union(base_input.subject, {"clearance": "restricted"}),
		"resource": object.union(base_input.resource, {"classification": "restricted"}),
	})
	res := decision with input as inp
	not res.allow
	"context.mfa_required" in res.deny_reasons
}

test_precedence_puts_tenant_denial_before_clearance if {
	inp := object.union(base_input, {
		"resource": object.union(base_input.resource, {"tenant_id": "partner-tenant", "classification": "restricted"}),
	})
	res := decision with input as inp
	res.matched_rule == "tenant.cross_tenant"
}

# ---- Metadata ----

test_policy_meta_is_versioned_and_default_deny if {
	meta := decision.policy_meta with input as {}
	meta.policy_version == "2026.12.1"
	meta.default_effect == "deny"
	meta.role_actions.analyst == {"document.read", "document.export"}
}
