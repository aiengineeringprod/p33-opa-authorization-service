# Domain: data classification, clearance, purpose and legal hold.
# These are attribute-based denials. They can only remove access that roles.rego granted.
package authz.documents

import rego.v1

classification_rank := {"internal": 1, "confidential": 2, "restricted": 3}

# Exports leave the tenant's controlled store, so they need an approved purpose code.
export_purpose_codes := {"audit", "legal"}

deny contains "document.clearance_too_low" if {
	classification_rank[input.resource.classification] > classification_rank[input.subject.clearance]
}

deny contains "document.export_purpose" if {
	input.action == "document.export"
	not export_purpose_codes[input.context.purpose_code]
}

deny contains "document.legal_hold" if {
	input.action in {"document.write", "document.export"}
	input.resource.legal_hold == true
}
