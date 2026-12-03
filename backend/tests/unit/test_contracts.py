import pytest
from pydantic import ValidationError

from app.contracts import ERROR_TAXONOMY, AuthorizeRequest, Principal
from tests.helpers import authorize_body


def test_valid_request_parses_with_defaults():
    request = AuthorizeRequest.model_validate(authorize_body())
    assert request.simulate == "none"
    assert request.resource.legal_hold is False


@pytest.mark.parametrize(
    "override",
    [
        {"action": "document.delete"},
        {"context": {"purpose_code": "support", "purpose": "hi"}},  # purpose shorter than 5
        {"context": {"purpose_code": "marketing", "purpose": "Campaign plan"}},  # not an approved code
        {"resource": {"id": "DOC 1", "tenant_id": "learning-lab"}},  # space is not allowed in id
        {"resource": {"id": "DOC-1", "tenant_id": ""}},  # empty tenant
        {"simulate": "crash_everything"},
    ],
)
def test_invalid_requests_are_rejected(override):
    with pytest.raises(ValidationError):
        AuthorizeRequest.model_validate(authorize_body(**override))


def test_unknown_fields_are_rejected_so_callers_cannot_inject_subject_claims():
    with pytest.raises(ValidationError):
        AuthorizeRequest.model_validate(authorize_body(subject={"roles": ["policy_admin"]}))


def test_boundary_purpose_length_is_accepted_at_200_and_rejected_at_201():
    ok = authorize_body(context={"purpose_code": "audit", "purpose": "x" * 200})
    too_long = authorize_body(context={"purpose_code": "audit", "purpose": "x" * 201})
    AuthorizeRequest.model_validate(ok)
    with pytest.raises(ValidationError):
        AuthorizeRequest.model_validate(too_long)


def test_principal_roles_must_be_known():
    with pytest.raises(ValidationError):
        Principal.model_validate(
            {"tenant_id": "t", "caller_id": "c", "roles": ["root"], "clearance": "internal", "mfa": True}
        )


def test_error_taxonomy_covers_every_required_failure_class():
    codes = {entry["code"] for entry in ERROR_TAXONOMY}
    assert {
        "VALIDATION_ERROR",
        "AUTHENTICATION_REQUIRED",
        "FORBIDDEN",
        "CONFLICT",
        "DEPENDENCY_TIMEOUT",
        "DEPENDENCY_UNAVAILABLE",
        "UNKNOWN_OUTCOME",
        "INTERNAL_ERROR",
        "NOT_FOUND",
    } <= codes
    retryable = {entry["code"] for entry in ERROR_TAXONOMY if entry["retryable"]}
    assert retryable == {"DEPENDENCY_TIMEOUT", "DEPENDENCY_UNAVAILABLE", "UNKNOWN_OUTCOME"}
