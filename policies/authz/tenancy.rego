# Domain: tenant isolation.
# The tenant on the subject comes from the authenticated API key, never from the request body.
# The resource tenant comes from the caller's request, so it is untrusted and must be compared here.
# Every rule in this file is a denial. Absence of a denial is not a grant; roles.rego grants access.
package authz.tenancy

import rego.v1

# Tenants registered in this deployment. Unknown tenants are denied even if a key maps to them.
known_tenants := {"learning-lab", "partner-tenant"}

subject_tenant_known if {
	known_tenants[input.subject.tenant_id]
}

resource_tenant_present if {
	input.resource.tenant_id
}

deny contains "tenant.unknown" if {
	not subject_tenant_known
}

deny contains "tenant.missing_scope" if {
	not resource_tenant_present
}

deny contains "tenant.cross_tenant" if {
	resource_tenant_present
	input.resource.tenant_id != input.subject.tenant_id
}
