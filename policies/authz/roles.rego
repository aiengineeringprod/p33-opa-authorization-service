# Domain: role-based grants.
# This is the only file that grants access. Each grant names the role and action that produced it.
# Anything not listed here is denied by default (see decision.rego).
package authz.roles

import rego.v1

role_actions := {
	"viewer": {"document.read"},
	"editor": {"document.read", "document.write"},
	"analyst": {"document.read", "document.export"},
	"policy_admin": {"document.read", "policy.publish"},
}

grant contains concat(".", ["role", role, input.action]) if {
	some role in input.subject.roles
	input.action in role_actions[role]
}
