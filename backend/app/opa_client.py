"""REST client for the OPA sidecar. Evaluation is a pure read, so a bounded retry is safe.

Every call has a deadline. Timeouts and unreachable-server errors are typed so the service can fail closed
with an honest error category instead of guessing an outcome.
"""

import asyncio
import logging
from typing import Any

import httpx

from .config import Settings
from .telemetry import opa_attempts, opa_duration

logger = logging.getLogger("p33.opa")

DECISION_PATH = "/v1/data/authz/decision"
META_PATH = "/v1/data/authz/decision/policy_meta"


class OpaError(Exception):
    """Base class for dependency failures. The service turns these into fail-closed denials."""

    category = "dependency_unavailable"


class OpaTimeout(OpaError):
    category = "dependency_timeout"


class OpaUnavailable(OpaError):
    category = "dependency_unavailable"


class OpaClient:
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None):
        self._settings = settings
        self._client = httpx.AsyncClient(
            base_url=settings.opa_url,
            timeout=httpx.Timeout(settings.opa_timeout_seconds),
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def evaluate(self, input_doc: dict[str, Any], simulate: str = "none") -> tuple[dict[str, Any] | None, int]:
        """Return (result, attempts). result is None when OPA answers with an undefined document."""
        attempts_allowed = 1 + self._settings.opa_max_retries
        last_error: OpaError | None = None
        for attempt in range(1, attempts_allowed + 1):
            try:
                result = await self._evaluate_once(
                    input_doc, simulate if attempt == 1 or simulate == "opa_timeout" else "none"
                )
                opa_attempts.labels(outcome="ok").inc()
                return result, attempt
            except OpaError as error:
                last_error = error
                opa_attempts.labels(outcome=error.category).inc()
                logger.warning("opa attempt %s failed: %s", attempt, error.category)
                if attempt < attempts_allowed:
                    await asyncio.sleep(self._settings.opa_retry_backoff_seconds * attempt)
        assert last_error is not None
        raise last_error

    async def _evaluate_once(self, input_doc: dict[str, Any], simulate: str) -> dict[str, Any] | None:
        if simulate == "opa_timeout":
            raise OpaTimeout("simulated timeout")
        if simulate == "opa_transient_once":
            # Simulated only for the first attempt; the retry reaches real OPA.
            raise OpaUnavailable("simulated transient failure")
        with opa_duration.time():
            try:
                response = await self._client.post(DECISION_PATH, json={"input": input_doc})
            except httpx.TimeoutException as error:
                raise OpaTimeout("deadline exceeded") from error
            except httpx.HTTPError as error:
                raise OpaUnavailable("transport error") from error
        if response.status_code >= 500:
            raise OpaUnavailable(f"opa status {response.status_code}")
        if response.status_code != 200:
            raise OpaUnavailable(f"unexpected opa status {response.status_code}")
        body = response.json()
        result = body.get("result")
        return result if isinstance(result, dict) else None

    async def policy_meta(self) -> dict[str, Any]:
        try:
            response = await self._client.post(META_PATH, json={"input": {}})
        except httpx.TimeoutException as error:
            raise OpaTimeout("deadline exceeded") from error
        except httpx.HTTPError as error:
            raise OpaUnavailable("transport error") from error
        if response.status_code != 200:
            raise OpaUnavailable(f"opa status {response.status_code}")
        result = response.json().get("result")
        if not isinstance(result, dict):
            raise OpaUnavailable("policy metadata is undefined")
        return result

    async def healthy(self) -> bool:
        try:
            response = await self._client.get("/health", params={"bundles": "false"})
        except httpx.HTTPError:
            return False
        return response.status_code == 200
