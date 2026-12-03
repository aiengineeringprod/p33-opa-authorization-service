# Domain: contextual step-up. Sensitive actions and restricted data need a strong session (MFA).
# The mfa claim comes from the authenticated principal, not from the request body.
package authz.context

import rego.v1

step_up_actions := {"policy.publish"}

deny contains "context.mfa_required" if {
	step_up_actions[input.action]
	not input.subject.mfa
}

deny contains "context.mfa_required" if {
	input.resource.classification == "restricted"
	not input.subject.mfa
}
