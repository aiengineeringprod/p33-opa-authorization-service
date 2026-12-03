"""Runtime configuration. Secrets arrive from the environment, never from source."""

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .contracts import Principal

BACKEND_DIR = Path(__file__).resolve().parents[1]


def _default_policy_source() -> Path:
    # In Compose the Rego files are mounted at /app/policy_src. Locally they sit beside the backend.
    return Path(os.getenv("POLICY_SOURCE_DIR", BACKEND_DIR.parent / "policies" / "authz"))


@dataclass(frozen=True)
class Settings:
    database_url: str
    auth_keys: dict[str, Principal]
    opa_url: str = "http://127.0.0.1:8181"
    opa_timeout_seconds: float = 0.5
    opa_max_retries: int = 1
    opa_retry_backoff_seconds: float = 0.05
    decision_cache_ttl_seconds: float = 5.0
    decision_cache_max_entries: int = 1024
    fault_injection: bool = False
    fixtures_dir: Path = BACKEND_DIR / "fixtures"
    policy_source_dir: Path = field(default_factory=_default_policy_source)

    @classmethod
    def from_env(cls) -> "Settings":
        keys = json.loads(os.environ["AUTH_KEYS"])
        if not isinstance(keys, dict) or not keys:
            raise ValueError("AUTH_KEYS must be a non-empty object")
        if any(len(key) < 32 or key.startswith("replace-") for key in keys):
            raise ValueError("Every API key must be random and at least 32 characters")
        return cls(
            database_url=os.environ["DATABASE_URL"],
            auth_keys={key: Principal.model_validate(value) for key, value in keys.items()},
            opa_url=os.getenv("OPA_URL", "http://127.0.0.1:8181").rstrip("/"),
            opa_timeout_seconds=float(os.getenv("OPA_TIMEOUT_SECONDS", "0.5")),
            opa_max_retries=int(os.getenv("OPA_MAX_RETRIES", "1")),
            decision_cache_ttl_seconds=float(os.getenv("DECISION_CACHE_TTL_SECONDS", "5")),
            decision_cache_max_entries=int(os.getenv("DECISION_CACHE_MAX_ENTRIES", "1024")),
            fault_injection=os.getenv("FAULT_INJECTION", "false").lower() == "true",
        )
