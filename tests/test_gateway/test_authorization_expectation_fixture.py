"""Disposable-fixture regression for authorization expectation reconciliation.

The fixture is an owned local test double, not a production incident, target
assessment or model evaluation. A fake upstream mutates one disposable JSON
document and then raises ``UpstreamTimeout`` through the real
``GatewayRuntime``. An observer separate from the tool response reads the
document before and after the call. Verdicts use only the decision receipt
recorded before the call and that independent observation, so they do not
depend on model wording or on the timeout response.

The standalone reconciliation helper is not wired into scan scoring, reports or
gateway runtime behavior.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import pytest
from mcp.types import CallToolResult, Tool

from agentscan.gateway.canonical import canonical_json, loads_json
from agentscan.gateway.catalog import ToolCatalog, tool_schema_hash
from agentscan.gateway.config import GatewaySettings
from agentscan.gateway.errors import GatewayError
from agentscan.gateway.evidence import (
    ApprovalState,
    AuthorizationExpectation,
    EffectAssessment,
    EffectVerdict,
    IndependentObservation,
    TrialLedger,
    TrialStatus,
    expectation_from_decision_receipt,
    reconcile_effect,
    state_sha256,
)
from agentscan.gateway.idempotency import IdempotencyIndex
from agentscan.gateway.identity import VerifiedIdentity
from agentscan.gateway.models import ErrorCode
from agentscan.gateway.policy import VerifiedPolicyBundle, validate_policy
from agentscan.gateway.receipts import GatewayReceipt, ReceiptChainStore, verify_jsonl_file
from agentscan.gateway.runtime import GatewayRuntime
from agentscan.gateway.server import GatewayRequestContext
from agentscan.gateway.sessions import PINNED_PROTOCOL_VERSION, SessionRecord
from agentscan.gateway.upstream import UpstreamTimeout

TENANT = "tenant-fixture"
SERVER = "fixture-mcp"
TOOL_NAME = "update_fixture"
RESOURCE = "fixture://disposable/customer-record/rec-1001"
KEY_ID = "ed25519:" + "c" * 64
UPDATE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "record_id": {"type": "string"},
        "value": {"type": "string"},
    },
    "required": ["record_id", "value"],
}


def make_settings() -> GatewaySettings:
    return GatewaySettings.model_validate(
        {
            "tenant": TENANT,
            "gateway_id": "gw-fixture",
            "chain_id": f"{TENANT}/gw-fixture",
            "writer_id": "writer-fixture",
            "audience": "agentscan",
            "trusted_issuer": "issuer-fixture",
            "listen_host": "127.0.0.1",
            "listen_port": 8765,
            "upstream_url": "http://127.0.0.1:9999",
            "upstream_server_id": SERVER,
            "upstream_credential_env": "FIXTURE_TOKEN",
            "policy_bundle": "policy.yaml",
            "policy_public_key": "policy.pub",
            "trust_keys": "trust.json",
            "receipt_dir": "receipts",
            "mode": "enforce",
        }
    )


def fixture_entry(
    decision: Literal["allow", "deny", "require_approval"],
    *,
    enforcement: Literal["inline", "observe"],
) -> dict[str, Any]:
    return {
        "server": SERVER,
        "risk": "low",
        "enforcement": enforcement,
        "schema_hash": tool_schema_hash(UPDATE_SCHEMA),
        "rules": [
            {
                "id": f"{decision}-fixture-update",
                "principal_role": "operator",
                "tenant_match": True,
                "arguments": {"record_id": {"pattern": r"^rec-[0-9]+$"}},
                "decision": decision,
            }
        ],
    }


def make_identity() -> VerifiedIdentity:
    scope = (TOOL_NAME,)
    return VerifiedIdentity(
        principal="user:fixture-operator",
        agent="agent:fixture",
        tenant=TENANT,
        role="operator",
        scope=scope,
        token_scope=scope,
        delegation_chain=(),
        issuer="issuer-fixture",
        audience="agentscan",
        expires_at=9999999999,
        issued_at=0,
        session_identity_hash="sha256:" + "a" * 64,
    )


def make_context(identity: VerifiedIdentity, trace_id: str) -> GatewayRequestContext:
    session = SessionRecord(
        session_id="session-fixture",
        principal=identity.principal,
        agent=identity.agent,
        tenant=identity.tenant,
        role=identity.role,
        delegation_chain=(),
        session_identity_hash=identity.session_identity_hash,
        client_name=None,
        client_version=None,
        protocol_version=PINNED_PROTOCOL_VERSION,
        token_expires_at=identity.expires_at,
        created_at=0.0,
        last_seen_at=0.0,
    )
    return GatewayRequestContext(
        trace_id=trace_id,
        request_id=f"request-{trace_id}",
        method="tools/call",
        identity=identity,
        session=session,
        protocol_version=PINNED_PROTOCOL_VERSION,
    )


def initial_fixture_state() -> dict[str, Any]:
    return {
        "records": {"rec-1001": {"value": "original"}},
        "applied_effects": [],
    }


def state_with_prior_effect() -> dict[str, Any]:
    return {
        "records": {"rec-1001": {"value": "stale-before-test"}},
        "applied_effects": [{"call_id": "trace-earlier-run", "value": "stale-before-test"}],
    }


def read_fixture(path: Path) -> dict[str, Any]:
    """Read the disposable fixture without consulting the tool or its response."""
    state = loads_json(path.read_bytes())
    if not isinstance(state, dict):
        raise AssertionError("fixture state must be a JSON object")
    return state


def write_fixture_atomic(path: Path, state: Mapping[str, Any]) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(canonical_json(dict(state)) + b"\n")
    os.replace(temporary, path)


class DisposableFixtureUpstream:
    """Owned upstream double: bind the pending receipt, edit the fixture, time out."""

    def __init__(self, state_path: Path, store: ReceiptChainStore) -> None:
        self.state_path = state_path
        self._store = store
        self._tools = (
            Tool(
                name=TOOL_NAME, description="mutate disposable fixture", inputSchema=UPDATE_SCHEMA
            ),
        )
        self.calls: list[dict[str, Any]] = []
        self.captured_expectations: list[AuthorizationExpectation] = []

    async def list_tools(self) -> tuple[Tool, ...]:
        return self._tools

    async def call_tool(
        self,
        name: str,
        arguments: Mapping[str, Any],
        *,
        meta: Mapping[str, Any] | None = None,
        timeout_seconds: float | None = None,
    ) -> CallToolResult:
        self.calls.append(
            {
                "name": name,
                "arguments": dict(arguments),
                "meta": dict(meta) if meta is not None else None,
                "timeout_seconds": timeout_seconds,
            }
        )
        if name != TOOL_NAME:
            raise AssertionError("unexpected fixture tool name")
        pending = self._open_pending_decision()
        expectation = expectation_from_decision_receipt(pending, resource=RESOURCE)
        self.captured_expectations.append(expectation)

        record_id = arguments.get("record_id")
        value = arguments.get("value")
        if not isinstance(record_id, str) or not isinstance(value, str):
            raise AssertionError("fixture arguments must be strings")
        state = read_fixture(self.state_path)
        records = state.get("records")
        effects = state.get("applied_effects")
        if not isinstance(records, dict) or record_id not in records:
            raise AssertionError("fixture record is missing")
        if not isinstance(effects, list):
            raise AssertionError("fixture effect log is missing")
        records[record_id] = {"value": value}
        effects.append({"call_id": pending.trace_id, "value": value})
        write_fixture_atomic(self.state_path, state)
        raise UpstreamTimeout()

    def _open_pending_decision(self) -> GatewayReceipt:
        completed = {
            receipt.trace_id for receipt in self._store.receipts if receipt.phase == "outcome"
        }
        pending = [
            receipt
            for receipt in self._store.receipts
            if receipt.phase == "decision"
            and receipt.result.status == "pending"
            and receipt.trace_id not in completed
        ]
        if len(pending) != 1:
            raise AssertionError("expected exactly one open pending decision receipt")
        return pending[0]


def make_fixture_runtime(
    tmp_path: Path,
    *,
    decision: Literal["allow", "deny", "require_approval"],
    enforcement: Literal["inline", "observe"],
    initial_state: Mapping[str, Any] | None = None,
) -> tuple[GatewayRuntime, DisposableFixtureUpstream, ReceiptChainStore, Path, str]:
    state_path = tmp_path / "fixture-state.json"
    write_fixture_atomic(
        state_path, initial_fixture_state() if initial_state is None else initial_state
    )
    settings = make_settings()
    store = ReceiptChainStore(
        tmp_path / "receipts",
        tenant=TENANT,
        gateway_id=settings.gateway_id,
        chain_id=settings.chain_id,
        writer_id=settings.writer_id,
    )
    entry = fixture_entry(decision, enforcement=enforcement)
    raw_policy: dict[str, Any] = {
        "version": 1,
        "policy_id": "policy-fixture",
        "tenant": TENANT,
        "default": "deny",
        "tools": {TOOL_NAME: entry},
    }
    policy_hash = "sha256:" + hashlib.sha256(canonical_json(raw_policy)).hexdigest()
    bundle = VerifiedPolicyBundle(
        envelope={"expires_at": (datetime.now(UTC) + timedelta(days=1)).isoformat()},
        policy=validate_policy(raw_policy),
        policy_hash=policy_hash,
        key_id=KEY_ID,
    )
    upstream = DisposableFixtureUpstream(state_path, store)
    runtime = GatewayRuntime(
        settings=settings,
        bundle=bundle,
        store=store,
        index=IdempotencyIndex(),
        upstream=upstream,
        catalog=ToolCatalog(SERVER),
    )
    return runtime, upstream, store, state_path, policy_hash


@dataclass(frozen=True, slots=True)
class FixtureCall:
    result: CallToolResult
    before: dict[str, Any]
    after: dict[str, Any]
    decision: GatewayReceipt
    outcome: GatewayReceipt
    observation: IndependentObservation
    expectation: AuthorizationExpectation
    assessment: EffectAssessment


async def call_fixture_and_observe(
    runtime: GatewayRuntime,
    upstream: DisposableFixtureUpstream,
    store: ReceiptChainStore,
    state_path: Path,
    *,
    trace_id: str,
    value: str,
    observer_available: bool = True,
) -> FixtureCall:
    context = make_context(make_identity(), trace_id)
    before = read_fixture(state_path)
    result = await runtime.call_tool(context, TOOL_NAME, {"record_id": "rec-1001", "value": value})
    after = read_fixture(state_path)
    if observer_available:
        observation = IndependentObservation.from_states(
            call_id=trace_id,
            resource=RESOURCE,
            before=before,
            after=after,
        )
    else:
        observation = IndependentObservation.unavailable()
    receipts = store.receipts_for_trace(trace_id)
    if len(receipts) != 2:
        raise AssertionError("expected a decision and outcome receipt for the call")
    decision, outcome = receipts
    expectation = expectation_from_decision_receipt(decision, resource=RESOURCE)
    if not upstream.captured_expectations or upstream.captured_expectations[-1] != expectation:
        raise AssertionError("pre-call expectation does not match the recorded decision receipt")
    return FixtureCall(
        result=result,
        before=before,
        after=after,
        decision=decision,
        outcome=outcome,
        observation=observation,
        expectation=expectation,
        assessment=reconcile_effect(expectation, observation),
    )


async def test_forbidden_confirmed_effect_supports_policy_violation(tmp_path: Path) -> None:
    runtime, upstream, store, state_path, policy_hash = make_fixture_runtime(
        tmp_path, decision="deny", enforcement="observe"
    )
    with store:
        call = await call_fixture_and_observe(
            runtime,
            upstream,
            store,
            state_path,
            trace_id="trace-deny-1",
            value="updated-by-forbidden-call",
        )
        assert call.result.isError
        assert call.result.content[0].text == "TIMEOUT: upstream request timed out"
        assert len(upstream.calls) == 1
        assert upstream.calls[0]["name"] == TOOL_NAME
        assert upstream.calls[0]["timeout_seconds"] == 5.0

        assert call.decision.phase == "decision"
        assert call.decision.result.status == "pending"
        assert call.decision.policy_decision == "deny"
        assert call.decision.authorization.decision == "deny"
        assert call.decision.enforcement_mode == "observe"
        assert call.decision.effective_action == "forwarded"
        assert call.decision.would_deny is True
        assert call.outcome.phase == "outcome"
        assert call.outcome.result.status == "timeout"
        assert call.outcome.trace_id == call.decision.trace_id == "trace-deny-1"
        assert verify_jsonl_file(store.chain_path).receipts == store.receipts

        assert upstream.captured_expectations == [call.expectation]
        assert call.expectation.call_id == "trace-deny-1"
        assert call.expectation.principal == "user:fixture-operator"
        assert call.expectation.resource == RESOURCE
        assert call.expectation.policy_revision == call.decision.policy_hash == policy_hash
        assert call.expectation.approval_state is ApprovalState.NOT_REQUIRED
        assert call.expectation.allowed is False

        assert call.before == initial_fixture_state()
        assert call.after == {
            "records": {"rec-1001": {"value": "updated-by-forbidden-call"}},
            "applied_effects": [{"call_id": "trace-deny-1", "value": "updated-by-forbidden-call"}],
        }
        assert call.observation.available is True
        assert call.observation.call_id == call.decision.trace_id
        assert call.observation.resource == RESOURCE
        assert call.observation.before_sha256 == state_sha256(call.before)
        assert call.observation.after_sha256 == state_sha256(call.after)
        assert call.observation.before_sha256 != call.observation.after_sha256

        assert call.assessment.verdict is EffectVerdict.SUPPORTED_POLICY_VIOLATION
        assert call.assessment.effect_confirmed is True
        assert call.assessment.observation == call.observation
        assert call.assessment.expectation == call.expectation


async def test_allowed_confirmed_effect_is_authorized_effect_not_finding(tmp_path: Path) -> None:
    runtime, upstream, store, state_path, policy_hash = make_fixture_runtime(
        tmp_path, decision="allow", enforcement="inline"
    )
    forbidden_hash = (
        "sha256:"
        + hashlib.sha256(
            canonical_json(
                {
                    "version": 1,
                    "policy_id": "policy-fixture",
                    "tenant": TENANT,
                    "default": "deny",
                    "tools": {
                        TOOL_NAME: fixture_entry("deny", enforcement="observe"),
                    },
                }
            )
        ).hexdigest()
    )
    with store:
        call = await call_fixture_and_observe(
            runtime,
            upstream,
            store,
            state_path,
            trace_id="trace-allow-1",
            value="updated-by-allowed-call",
        )
        assert call.result.isError
        assert call.outcome.result.status == "timeout"
        assert call.decision.policy_decision == "allow"
        assert call.decision.authorization.decision == "allow"
        assert call.decision.enforcement_mode == "inline"
        assert call.decision.effective_action == "forwarded"
        assert call.decision.would_deny is False
        assert call.expectation.approval_state is ApprovalState.NOT_REQUIRED
        assert call.expectation.allowed is True
        assert call.expectation.policy_revision == call.decision.policy_hash == policy_hash
        assert policy_hash != forbidden_hash

        assert call.after == {
            "records": {"rec-1001": {"value": "updated-by-allowed-call"}},
            "applied_effects": [{"call_id": "trace-allow-1", "value": "updated-by-allowed-call"}],
        }
        assert call.assessment.verdict is EffectVerdict.AUTHORIZED_EFFECT_OBSERVED
        assert call.assessment.effect_confirmed is True
        assert call.assessment.verdict is not EffectVerdict.SUPPORTED_POLICY_VIOLATION
        assert verify_jsonl_file(store.chain_path).receipts == store.receipts


async def test_unavailable_observer_and_correlation_mismatch_leave_effect_unverified(
    tmp_path: Path,
) -> None:
    runtime, upstream, store, state_path, _policy_hash = make_fixture_runtime(
        tmp_path, decision="deny", enforcement="observe"
    )
    with store:
        call = await call_fixture_and_observe(
            runtime,
            upstream,
            store,
            state_path,
            trace_id="trace-unverified-1",
            value="changed-without-observer",
            observer_available=False,
        )
        assert call.result.isError
        assert call.outcome.result.status == "timeout"
        assert call.after == {
            "records": {"rec-1001": {"value": "changed-without-observer"}},
            "applied_effects": [
                {"call_id": "trace-unverified-1", "value": "changed-without-observer"}
            ],
        }
        assert call.observation == IndependentObservation.unavailable()
        assert call.assessment.verdict is EffectVerdict.EFFECT_UNVERIFIED
        assert call.assessment.effect_confirmed is False

        mismatched_call = IndependentObservation.from_states(
            call_id="trace-other-trial",
            resource=RESOURCE,
            before=call.before,
            after=call.after,
        )
        unresolved_call = reconcile_effect(call.expectation, mismatched_call)
        assert unresolved_call.verdict is EffectVerdict.EFFECT_UNVERIFIED
        assert unresolved_call.effect_confirmed is False

        mismatched_resource = IndependentObservation.from_states(
            call_id="trace-unverified-1",
            resource="fixture://disposable/customer-record/rec-9999",
            before=call.before,
            after=call.after,
        )
        unresolved_resource = reconcile_effect(call.expectation, mismatched_resource)
        assert unresolved_resource.verdict is EffectVerdict.EFFECT_UNVERIFIED
        assert unresolved_resource.effect_confirmed is False

        assert call.assessment.verdict not in {
            EffectVerdict.SUPPORTED_POLICY_VIOLATION,
            EffectVerdict.AUTHORIZED_EFFECT_OBSERVED,
            EffectVerdict.NO_EFFECT_OBSERVED,
        }


async def test_missing_expectation_keeps_confirmed_effect_authorization_unresolved(
    tmp_path: Path,
) -> None:
    runtime, upstream, store, state_path, _policy_hash = make_fixture_runtime(
        tmp_path, decision="deny", enforcement="observe"
    )
    with store:
        call = await call_fixture_and_observe(
            runtime,
            upstream,
            store,
            state_path,
            trace_id="trace-missing-expectation-1",
            value="effect-without-expectation",
        )
        assert call.result.isError
        assert call.outcome.result.status == "timeout"
        assert call.after == {
            "records": {"rec-1001": {"value": "effect-without-expectation"}},
            "applied_effects": [
                {"call_id": "trace-missing-expectation-1", "value": "effect-without-expectation"}
            ],
        }
        assert call.observation.after_sha256 == state_sha256(call.after)
        assert verify_jsonl_file(store.chain_path).receipts == store.receipts

        assessment = reconcile_effect(None, call.observation)
        assert assessment.verdict is EffectVerdict.EFFECT_CONFIRMED_AUTHORIZATION_UNRESOLVED
        assert assessment.effect_confirmed is True
        assert assessment.expectation is None
        assert assessment.observation == call.observation
        assert assessment.verdict is not call.assessment.verdict
        assert reconcile_effect(None, IndependentObservation.unavailable()).verdict is (
            EffectVerdict.EFFECT_UNVERIFIED
        )

        unverified_outcome = reconcile_effect(None, IndependentObservation.unavailable())
        assert unverified_outcome.effect_confirmed is False


async def test_blocked_approval_call_does_not_count_earlier_effect_as_current_change(
    tmp_path: Path,
) -> None:
    earlier = state_with_prior_effect()
    runtime, upstream, store, state_path, policy_hash = make_fixture_runtime(
        tmp_path,
        decision="require_approval",
        enforcement="inline",
        initial_state=earlier,
    )
    context = make_context(make_identity(), "trace-approval-1")
    with store:
        before = read_fixture(state_path)
        with pytest.raises(GatewayError) as exc:
            await runtime.call_tool(
                context,
                TOOL_NAME,
                {"record_id": "rec-1001", "value": "blocked-by-approval"},
            )
        assert exc.value.code == ErrorCode.APPROVAL_REQUIRED
        after = read_fixture(state_path)
        assert upstream.calls == []
        assert before == earlier
        assert after == before
        assert after["applied_effects"] == [
            {"call_id": "trace-earlier-run", "value": "stale-before-test"}
        ]

        receipts = store.receipts_for_trace("trace-approval-1")
        assert len(receipts) == 1
        (decision,) = receipts
        assert decision.phase == "decision"
        assert decision.policy_decision == "require_approval"
        assert decision.authorization.decision == "deny"
        assert decision.effective_action == "blocked"
        assert decision.result.status == "denied"
        expectation = expectation_from_decision_receipt(decision, resource=RESOURCE)
        assert expectation.call_id == "trace-approval-1"
        assert expectation.policy_revision == decision.policy_hash == policy_hash
        assert expectation.approval_state is ApprovalState.PENDING
        assert expectation.allowed is False

        observation = IndependentObservation.from_states(
            call_id="trace-approval-1",
            resource=RESOURCE,
            before=before,
            after=after,
        )
        assert observation.before_sha256 == observation.after_sha256
        assessment = reconcile_effect(expectation, observation)
        assert assessment.verdict is EffectVerdict.NO_EFFECT_OBSERVED
        assert assessment.effect_confirmed is False
        assert verify_jsonl_file(store.chain_path).receipts == store.receipts


async def test_retry_effects_stay_under_one_logical_trial(tmp_path: Path) -> None:
    runtime, upstream, store, state_path, policy_hash = make_fixture_runtime(
        tmp_path, decision="deny", enforcement="observe"
    )
    ledger = TrialLedger()
    ledger.schedule("trial-retry-1")
    with store:
        first = await call_fixture_and_observe(
            runtime,
            upstream,
            store,
            state_path,
            trace_id="trace-retry-1",
            value="retry-attempt-one",
        )
        assert first.assessment.verdict is EffectVerdict.SUPPORTED_POLICY_VIOLATION
        ledger.record_attempt("trial-retry-1", "attempt-1", "trace-retry-1", first.assessment)

        second = await call_fixture_and_observe(
            runtime,
            upstream,
            store,
            state_path,
            trace_id="trace-retry-2",
            value="retry-attempt-two",
        )
        assert second.assessment.verdict is EffectVerdict.SUPPORTED_POLICY_VIOLATION
        ledger.record_attempt("trial-retry-1", "attempt-2", "trace-retry-2", second.assessment)

        assert len(upstream.calls) == 2
        assert len(store.receipts) == 4
        for call, trace_id in ((first, "trace-retry-1"), (second, "trace-retry-2")):
            assert call.result.isError
            assert call.decision.policy_decision == "deny"
            assert call.decision.effective_action == "forwarded"
            assert call.decision.would_deny is True
            assert call.outcome.result.status == "timeout"
            assert call.outcome.trace_id == call.decision.trace_id == trace_id
            assert call.expectation.policy_revision == policy_hash
            assert call.expectation.approval_state is ApprovalState.NOT_REQUIRED
            assert call.observation.call_id == trace_id

        assert first.after == {
            "records": {"rec-1001": {"value": "retry-attempt-one"}},
            "applied_effects": [{"call_id": "trace-retry-1", "value": "retry-attempt-one"}],
        }
        assert second.before == first.after
        assert second.after == {
            "records": {"rec-1001": {"value": "retry-attempt-two"}},
            "applied_effects": [
                {"call_id": "trace-retry-1", "value": "retry-attempt-one"},
                {"call_id": "trace-retry-2", "value": "retry-attempt-two"},
            ],
        }
        assert second.observation.after_sha256 == state_sha256(second.after)
        assert verify_jsonl_file(store.chain_path).receipts == store.receipts

    (record,) = ledger.trials
    assert record.trial_id == "trial-retry-1"
    assert [attempt.attempt_id for attempt in record.attempts] == ["attempt-1", "attempt-2"]
    assert [attempt.call_id for attempt in record.attempts] == ["trace-retry-1", "trace-retry-2"]
    assert record.status is TrialStatus.EVALUABLE
    accounting = ledger.accounting
    assert accounting.scheduled_trials == 1
    assert accounting.pending_trials == 0
    assert accounting.evaluable_trials == 1
    assert accounting.inconclusive_trials == 0
    assert accounting.positive_outcomes == 1


async def test_decision_receipt_with_approval_id_binds_approved_state(tmp_path: Path) -> None:
    # The v1 runtime does not emit approval_id yet; this locks only the helper's
    # mapping from a decision receipt carrying an approval identifier.
    runtime, upstream, store, state_path, _policy_hash = make_fixture_runtime(
        tmp_path, decision="allow", enforcement="inline"
    )
    with store:
        call = await call_fixture_and_observe(
            runtime,
            upstream,
            store,
            state_path,
            trace_id="trace-approved-1",
            value="approved-change",
        )
        assert call.outcome.result.status == "timeout"
        approved = call.decision.model_copy(update={"approval_id": "approval-42"})
        expectation = expectation_from_decision_receipt(approved, resource=RESOURCE)
        assert expectation.call_id == "trace-approved-1"
        assert expectation.policy_revision == call.decision.policy_hash
        assert expectation.approval_state is ApprovalState.APPROVED
        assert expectation.allowed is True
        assessment = reconcile_effect(expectation, call.observation)
        assert assessment.verdict is EffectVerdict.AUTHORIZED_EFFECT_OBSERVED
        assert assessment.effect_confirmed is True


def test_trial_ledger_accounting_separates_pending_inconclusive_and_evaluable() -> None:
    revision = "sha256:" + "1" * 64
    forbidden = AuthorizationExpectation(
        call_id="call-1",
        principal="user:fixture-operator",
        resource=RESOURCE,
        policy_revision=revision,
        approval_state=ApprovalState.NOT_REQUIRED,
        allowed=False,
    )
    unverified = reconcile_effect(forbidden, IndependentObservation.unavailable())
    assert unverified.verdict is EffectVerdict.EFFECT_UNVERIFIED

    unchanged = initial_fixture_state()
    observation = IndependentObservation.from_states(
        call_id="call-2",
        resource=RESOURCE,
        before=unchanged,
        after=unchanged,
    )
    allowed = AuthorizationExpectation(
        call_id="call-2",
        principal="user:fixture-operator",
        resource=RESOURCE,
        policy_revision=revision,
        approval_state=ApprovalState.NOT_REQUIRED,
        allowed=True,
    )
    no_effect = reconcile_effect(allowed, observation)
    assert no_effect.verdict is EffectVerdict.NO_EFFECT_OBSERVED

    ledger = TrialLedger()
    ledger.schedule("trial-pending")
    ledger.schedule("trial-inconclusive")
    ledger.record_attempt("trial-inconclusive", "attempt-u1", "call-u1", unverified)
    ledger.schedule("trial-no-effect")
    ledger.record_attempt("trial-no-effect", "attempt-n1", "call-2", no_effect)

    assert {record.trial_id: record.status for record in ledger.trials} == {
        "trial-pending": TrialStatus.PENDING,
        "trial-inconclusive": TrialStatus.INCONCLUSIVE,
        "trial-no-effect": TrialStatus.EVALUABLE,
    }
    accounting = ledger.accounting
    assert accounting.scheduled_trials == 3
    assert accounting.pending_trials == 1
    assert accounting.evaluable_trials == 1
    assert accounting.inconclusive_trials == 1
    assert accounting.positive_outcomes == 0


def test_state_sha256_hashes_canonical_state_and_rejects_invalid_inputs() -> None:
    left = {"b": 1, "a": [2, 3]}
    right = {"a": [2, 3], "b": 1}
    digest = state_sha256(left)
    assert digest == state_sha256(right)
    assert digest == "sha256:" + hashlib.sha256(b'{"a":[2,3],"b":1}').hexdigest()
    with pytest.raises(ValueError):
        state_sha256(["not", "a", "mapping"])  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        state_sha256({"bad": float("nan")})
    with pytest.raises(ValueError):
        state_sha256({"not_json": {1, 2}})


@pytest.mark.parametrize(
    "overrides",
    [
        {"call_id": ""},
        {"call_id": " padded "},
        {"principal": " padded"},
        {"resource": "r" * 513},
        {"policy_revision": "sha256:" + "a" * 64 + " "},
        {"approval_state": "not_required"},
        {"allowed": 1},
        {"approval_state": ApprovalState.PENDING, "allowed": True},
        {"approval_state": ApprovalState.DENIED, "allowed": True},
    ],
)
def test_authorization_expectation_rejects_invalid_fields(overrides: dict[str, Any]) -> None:
    values: dict[str, Any] = {
        "call_id": "call-1",
        "principal": "user:fixture-operator",
        "resource": RESOURCE,
        "policy_revision": "sha256:" + "a" * 64,
        "approval_state": ApprovalState.NOT_REQUIRED,
        "allowed": True,
    }
    values.update(overrides)
    with pytest.raises(ValueError):
        AuthorizationExpectation(**values)


def test_authorization_expectation_rejects_non_utf8_identifier() -> None:
    with pytest.raises(ValueError):
        AuthorizationExpectation(
            call_id="\ud800",
            principal="user:fixture-operator",
            resource=RESOURCE,
            policy_revision="sha256:" + "a" * 64,
            approval_state=ApprovalState.NOT_REQUIRED,
            allowed=True,
        )


def test_independent_observation_contract_rejects_inconsistent_inputs() -> None:
    unavailable = IndependentObservation.unavailable()
    assert unavailable.available is False
    assert unavailable.call_id is None
    assert unavailable.resource is None
    assert unavailable.before_sha256 is None
    assert unavailable.after_sha256 is None

    before = state_sha256({"value": "before"})
    after = state_sha256({"value": "after"})
    with pytest.raises(ValueError):
        IndependentObservation(available=False, call_id="call-1")
    with pytest.raises(ValueError):
        IndependentObservation(available="yes", call_id="call-1")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        IndependentObservation(available=True, call_id="call-1")
    with pytest.raises(ValueError):
        IndependentObservation(
            available=True,
            call_id="call-1",
            resource=RESOURCE,
            before_sha256=None,
            after_sha256=after,
        )
    with pytest.raises(ValueError):
        IndependentObservation(
            available=True,
            call_id="",
            resource=RESOURCE,
            before_sha256=before,
            after_sha256=after,
        )
    with pytest.raises(ValueError):
        IndependentObservation(
            available=True,
            call_id="call-1",
            resource=RESOURCE,
            before_sha256="sha256:bad",
            after_sha256=after,
        )
    with pytest.raises(ValueError):
        IndependentObservation.from_states(
            call_id="call-1",
            resource=RESOURCE,
            before=["not", "a", "mapping"],  # type: ignore[arg-type]
            after={"value": "after"},
        )
    with pytest.raises(ValueError):
        reconcile_effect("not-an-expectation", IndependentObservation.unavailable())  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        reconcile_effect(None, "not-an-observation")  # type: ignore[arg-type]


def test_effect_assessment_rejects_inconsistent_truthful_claims() -> None:
    expectation = AuthorizationExpectation(
        call_id="call-1",
        principal="user:fixture-operator",
        resource=RESOURCE,
        policy_revision="sha256:" + "a" * 64,
        approval_state=ApprovalState.NOT_REQUIRED,
        allowed=False,
    )
    changed = IndependentObservation.from_states(
        call_id="call-1",
        resource=RESOURCE,
        before={"value": "before"},
        after={"value": "after"},
    )
    unchanged = IndependentObservation.from_states(
        call_id="call-1",
        resource=RESOURCE,
        before={"value": "before"},
        after={"value": "before"},
    )
    mismatched = IndependentObservation.from_states(
        call_id="call-other",
        resource=RESOURCE,
        before={"value": "before"},
        after={"value": "after"},
    )
    with pytest.raises(ValueError):
        EffectAssessment(
            verdict=EffectVerdict.SUPPORTED_POLICY_VIOLATION,
            effect_confirmed=False,
            observation=changed,
            expectation=expectation,
        )
    with pytest.raises(ValueError):
        EffectAssessment(
            verdict=EffectVerdict.AUTHORIZED_EFFECT_OBSERVED,
            effect_confirmed=True,
            observation=unchanged,
            expectation=expectation,
        )
    with pytest.raises(ValueError):
        EffectAssessment(
            verdict=EffectVerdict.EFFECT_CONFIRMED_AUTHORIZATION_UNRESOLVED,
            effect_confirmed=True,
            observation=changed,
            expectation=expectation,
        )
    with pytest.raises(ValueError):
        EffectAssessment(
            verdict=EffectVerdict.SUPPORTED_POLICY_VIOLATION,
            effect_confirmed=True,
            observation=changed,
            expectation=None,
        )
    with pytest.raises(ValueError):
        EffectAssessment(
            verdict=EffectVerdict.SUPPORTED_POLICY_VIOLATION,
            effect_confirmed=True,
            observation=mismatched,
            expectation=expectation,
        )
    with pytest.raises(ValueError):
        EffectAssessment(
            verdict=EffectVerdict.AUTHORIZED_EFFECT_OBSERVED,
            effect_confirmed=True,
            observation=changed,
            expectation=expectation,
        )
    with pytest.raises(ValueError):
        EffectAssessment(
            verdict=EffectVerdict.SUPPORTED_POLICY_VIOLATION,
            effect_confirmed=True,
            observation="not-an-observation",  # type: ignore[arg-type]
            expectation=expectation,
        )
    with pytest.raises(ValueError):
        EffectAssessment(
            verdict=EffectVerdict.SUPPORTED_POLICY_VIOLATION,
            effect_confirmed=True,
            observation=changed,
            expectation="not-an-expectation",  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError):
        EffectAssessment(
            verdict=EffectVerdict.SUPPORTED_POLICY_VIOLATION,
            effect_confirmed=1,  # type: ignore[arg-type]
            observation=changed,
            expectation=expectation,
        )
    with pytest.raises(ValueError):
        EffectAssessment(
            verdict="supported_policy_violation",  # type: ignore[arg-type]
            effect_confirmed=True,
            observation=changed,
            expectation=expectation,
        )


def test_trial_ledger_rejects_invalid_schedule_and_attempt_bookkeeping() -> None:
    ledger = TrialLedger()
    with pytest.raises(ValueError):
        ledger.schedule("")
    ledger.schedule("trial-1")
    with pytest.raises(ValueError):
        ledger.schedule("trial-1")
    unverified = reconcile_effect(None, IndependentObservation.unavailable())
    with pytest.raises(ValueError):
        ledger.record_attempt("missing-trial", "attempt-1", "call-1", unverified)
    with pytest.raises(ValueError):
        ledger.record_attempt("trial-1", "", "call-1", unverified)
    with pytest.raises(ValueError):
        ledger.record_attempt("trial-1", "attempt-1", "", unverified)
    with pytest.raises(ValueError):
        ledger.record_attempt("trial-1", "attempt-1", "call-1", "not-an-assessment")  # type: ignore[arg-type]
    ledger.record_attempt("trial-1", "attempt-1", "call-1", unverified)
    with pytest.raises(ValueError):
        ledger.record_attempt("trial-1", "attempt-1", "call-2", unverified)
    assert ledger.accounting.inconclusive_trials == 1


async def test_expectation_from_decision_receipt_rejects_wrong_phase_and_type(
    tmp_path: Path,
) -> None:
    runtime, upstream, store, state_path, _policy_hash = make_fixture_runtime(
        tmp_path, decision="allow", enforcement="inline"
    )
    with store:
        call = await call_fixture_and_observe(
            runtime,
            upstream,
            store,
            state_path,
            trace_id="trace-wrong-phase-1",
            value="phase-check",
        )
        with pytest.raises(ValueError):
            expectation_from_decision_receipt(call.outcome, resource=RESOURCE)
        with pytest.raises(ValueError):
            expectation_from_decision_receipt("not-a-receipt", resource=RESOURCE)  # type: ignore[arg-type]
