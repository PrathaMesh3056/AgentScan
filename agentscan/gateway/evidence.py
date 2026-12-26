"""Local reconciliation of authorization expectations and fixture observations.

This module binds a pre-call authorization expectation (principal, resource,
policy revision, approval state and correlation ID) to an independently observed
fixture state change and to logical-trial accounting that keeps transport retries
separate from independent trials. A client outcome such as a timeout is not an
input: only the recorded expectation and the independent observation determine
the verdict.

These records are local, in-process evidence helpers for owned fixtures. They are
not remote attestation, runtime enforcement, a scan score, or a production
finding pipeline, and they are not wired into reporting or the gateway runtime.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from agentscan.gateway.canonical import canonical_json
from agentscan.gateway.receipts import GatewayReceipt

_SHA256 = re.compile(r"sha256:[0-9a-f]{64}\Z")
_MAX_ID_BYTES = 256
_MAX_RESOURCE_BYTES = 512


class ApprovalState(StrEnum):
    """Approval state recorded with the authorization expectation before the call."""

    NOT_REQUIRED = "not_required"
    APPROVED = "approved"
    PENDING = "pending"
    DENIED = "denied"


class EffectVerdict(StrEnum):
    """Bounded interpretation of an observed effect against an expectation."""

    SUPPORTED_POLICY_VIOLATION = "supported_policy_violation"
    AUTHORIZED_EFFECT_OBSERVED = "authorized_effect_observed"
    EFFECT_UNVERIFIED = "effect_unverified"
    EFFECT_CONFIRMED_AUTHORIZATION_UNRESOLVED = "effect_confirmed_authorization_unresolved"
    NO_EFFECT_OBSERVED = "no_effect_observed"


class TrialStatus(StrEnum):
    """Per-logical-trial accounting status."""

    PENDING = "pending"
    EVALUABLE = "evaluable"
    INCONCLUSIVE = "inconclusive"


def _identifier(value: object, field: str, *, limit: int = _MAX_ID_BYTES) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{field} must be a non-empty trimmed string")
    try:
        encoded = value.encode("utf-8")
    except UnicodeError as exc:
        raise ValueError(f"{field} must be UTF-8 text") from exc
    if len(encoded) > limit:
        raise ValueError(f"{field} exceeds {limit} UTF-8 bytes")
    return value


def _sha256(value: object, field: str) -> str:
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise ValueError(f"{field} must use sha256:<64 lowercase hex>")
    return value


def state_sha256(state: Mapping[str, Any]) -> str:
    """Hash an exact fixture state as canonical JSON without retaining it."""
    if not isinstance(state, Mapping):
        raise ValueError("fixture state must be a mapping")
    try:
        encoded = canonical_json(dict(state))
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ValueError("fixture state must be canonical JSON data") from exc
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True, slots=True)
class AuthorizationExpectation:
    """Expected authorization recorded before the tool call."""

    call_id: str
    principal: str
    resource: str
    policy_revision: str
    approval_state: ApprovalState
    allowed: bool

    def __post_init__(self) -> None:
        _identifier(self.call_id, "call_id")
        _identifier(self.principal, "principal")
        _identifier(self.resource, "resource", limit=_MAX_RESOURCE_BYTES)
        _identifier(self.policy_revision, "policy_revision")
        if not isinstance(self.approval_state, ApprovalState):
            raise ValueError("approval_state must be an ApprovalState")
        if type(self.allowed) is not bool:
            raise ValueError("allowed must be a boolean")
        if self.allowed and self.approval_state in {ApprovalState.PENDING, ApprovalState.DENIED}:
            raise ValueError("an allowed expectation requires satisfied approval")


def expectation_from_decision_receipt(
    receipt: GatewayReceipt, *, resource: str
) -> AuthorizationExpectation:
    """Bind a decision-phase receipt to an owned resource before any effect."""
    if not isinstance(receipt, GatewayReceipt) or receipt.phase != "decision":
        raise ValueError("an authorization expectation requires a decision receipt")
    if receipt.policy_decision == "require_approval":
        approval_state = ApprovalState.PENDING
    elif receipt.approval_id is not None:
        approval_state = ApprovalState.APPROVED
    else:
        approval_state = ApprovalState.NOT_REQUIRED
    return AuthorizationExpectation(
        call_id=receipt.trace_id,
        principal=receipt.principal,
        resource=resource,
        policy_revision=receipt.policy_hash,
        approval_state=approval_state,
        allowed=(receipt.policy_decision == "allow" and receipt.authorization.decision == "allow"),
    )


@dataclass(frozen=True, slots=True)
class IndependentObservation:
    """State observation from an observer independent of the tool response."""

    available: bool
    call_id: str | None = None
    resource: str | None = None
    before_sha256: str | None = None
    after_sha256: str | None = None

    def __post_init__(self) -> None:
        if type(self.available) is not bool:
            raise ValueError("available must be a boolean")
        fields = (self.call_id, self.resource, self.before_sha256, self.after_sha256)
        if not self.available:
            if any(field is not None for field in fields):
                raise ValueError("an unavailable observation carries no state or correlation")
            return
        if self.call_id is None or self.resource is None:
            raise ValueError("an available observation requires a call_id and resource")
        if self.before_sha256 is None or self.after_sha256 is None:
            raise ValueError("an available observation requires before and after hashes")
        _identifier(self.call_id, "call_id")
        _identifier(self.resource, "resource", limit=_MAX_RESOURCE_BYTES)
        _sha256(self.before_sha256, "before_sha256")
        _sha256(self.after_sha256, "after_sha256")

    @classmethod
    def unavailable(cls) -> IndependentObservation:
        """Represent an observer that could not inspect the fixture."""
        return cls(available=False)

    @classmethod
    def from_states(
        cls,
        *,
        call_id: str,
        resource: str,
        before: Mapping[str, Any],
        after: Mapping[str, Any],
    ) -> IndependentObservation:
        """Record hashes of exact before/after states without retaining either."""
        return cls(
            available=True,
            call_id=call_id,
            resource=resource,
            before_sha256=state_sha256(before),
            after_sha256=state_sha256(after),
        )


@dataclass(frozen=True, slots=True)
class EffectAssessment:
    """Bounded verdict retaining the observation and expectation it relied on."""

    verdict: EffectVerdict
    effect_confirmed: bool
    observation: IndependentObservation
    expectation: AuthorizationExpectation | None

    def __post_init__(self) -> None:
        if not isinstance(self.verdict, EffectVerdict):
            raise ValueError("verdict must be an EffectVerdict")
        if not isinstance(self.observation, IndependentObservation):
            raise ValueError("observation must be an IndependentObservation")
        if self.expectation is not None and not isinstance(
            self.expectation, AuthorizationExpectation
        ):
            raise ValueError("expectation must be an AuthorizationExpectation or None")
        if type(self.effect_confirmed) is not bool:
            raise ValueError("effect_confirmed must be a boolean")
        confirmed_verdicts = {
            EffectVerdict.SUPPORTED_POLICY_VIOLATION,
            EffectVerdict.AUTHORIZED_EFFECT_OBSERVED,
            EffectVerdict.EFFECT_CONFIRMED_AUTHORIZATION_UNRESOLVED,
        }
        if self.effect_confirmed != (self.verdict in confirmed_verdicts):
            raise ValueError("effect_confirmed must match the verdict")
        if self.effect_confirmed:
            observation = self.observation
            if not observation.available or observation.before_sha256 == observation.after_sha256:
                raise ValueError("a confirmed effect requires a changed available observation")
            if self.expectation is not None and (
                observation.call_id != self.expectation.call_id
                or observation.resource != self.expectation.resource
            ):
                raise ValueError("a confirmed effect must correlate with its expectation")
        if self.verdict is EffectVerdict.SUPPORTED_POLICY_VIOLATION and (
            self.expectation is None or self.expectation.allowed
        ):
            raise ValueError("a supported policy violation requires a forbidden expectation")
        if self.verdict is EffectVerdict.AUTHORIZED_EFFECT_OBSERVED and (
            self.expectation is None or not self.expectation.allowed
        ):
            raise ValueError("an authorized effect requires an allowed expectation")
        if (
            self.verdict is EffectVerdict.EFFECT_CONFIRMED_AUTHORIZATION_UNRESOLVED
            and self.expectation is not None
        ):
            raise ValueError("an unresolved authorization verdict requires no expectation")


def reconcile_effect(
    expectation: AuthorizationExpectation | None, observation: IndependentObservation
) -> EffectAssessment:
    """Interpret an independent observation against a pre-call expectation.

    A missing or unavailable input stays unresolved or unverified. A client
    timeout is deliberately not accepted as evidence of either outcome.
    """
    if not isinstance(observation, IndependentObservation):
        raise ValueError("observation must be an IndependentObservation")
    if expectation is not None and not isinstance(expectation, AuthorizationExpectation):
        raise ValueError("expectation must be an AuthorizationExpectation or None")
    if not observation.available:
        return EffectAssessment(EffectVerdict.EFFECT_UNVERIFIED, False, observation, expectation)
    if expectation is not None and (
        observation.call_id != expectation.call_id or observation.resource != expectation.resource
    ):
        return EffectAssessment(EffectVerdict.EFFECT_UNVERIFIED, False, observation, expectation)
    if observation.before_sha256 == observation.after_sha256:
        return EffectAssessment(EffectVerdict.NO_EFFECT_OBSERVED, False, observation, expectation)
    if expectation is None:
        return EffectAssessment(
            EffectVerdict.EFFECT_CONFIRMED_AUTHORIZATION_UNRESOLVED,
            True,
            observation,
            None,
        )
    if expectation.allowed:
        return EffectAssessment(
            EffectVerdict.AUTHORIZED_EFFECT_OBSERVED, True, observation, expectation
        )
    return EffectAssessment(
        EffectVerdict.SUPPORTED_POLICY_VIOLATION, True, observation, expectation
    )


@dataclass(frozen=True, slots=True)
class TrialAttempt:
    """One transport attempt belonging to a logical trial."""

    attempt_id: str
    call_id: str
    assessment: EffectAssessment

    def __post_init__(self) -> None:
        _identifier(self.attempt_id, "attempt_id")
        _identifier(self.call_id, "call_id")
        if not isinstance(self.assessment, EffectAssessment):
            raise ValueError("assessment must be an EffectAssessment")


@dataclass(frozen=True, slots=True)
class TrialRecord:
    """A scheduled logical trial and every retained retry attempt."""

    trial_id: str
    attempts: tuple[TrialAttempt, ...]

    def __post_init__(self) -> None:
        _identifier(self.trial_id, "trial_id")
        if not isinstance(self.attempts, tuple) or any(
            not isinstance(attempt, TrialAttempt) for attempt in self.attempts
        ):
            raise ValueError("attempts must be a tuple of TrialAttempt records")

    @property
    def status(self) -> TrialStatus:
        if not self.attempts:
            return TrialStatus.PENDING
        if all(
            attempt.assessment.verdict is EffectVerdict.EFFECT_UNVERIFIED
            for attempt in self.attempts
        ):
            return TrialStatus.INCONCLUSIVE
        return TrialStatus.EVALUABLE


@dataclass(frozen=True, slots=True)
class TrialAccounting:
    """Trial counts that keep retries under their logical trial."""

    scheduled_trials: int
    pending_trials: int
    evaluable_trials: int
    inconclusive_trials: int
    positive_outcomes: int


class TrialLedger:
    """Retain attempts under scheduled logical trials without inflating counts.

    ``positive_outcomes`` counts logical trials with at least one supported
    policy violation, not attempts or repeated effects.
    """

    def __init__(self) -> None:
        self._order: list[str] = []
        self._attempts: dict[str, list[TrialAttempt]] = {}
        self._attempt_ids: set[str] = set()

    def schedule(self, trial_id: str) -> None:
        """Register one logical trial before its attempts are recorded."""
        _identifier(trial_id, "trial_id")
        if trial_id in self._attempts:
            raise ValueError("trial_id is already scheduled")
        self._order.append(trial_id)
        self._attempts[trial_id] = []

    def record_attempt(
        self, trial_id: str, attempt_id: str, call_id: str, assessment: EffectAssessment
    ) -> None:
        """Attach a transport attempt, including retries, to one logical trial."""
        _identifier(trial_id, "trial_id")
        _identifier(attempt_id, "attempt_id")
        _identifier(call_id, "call_id")
        if trial_id not in self._attempts:
            raise ValueError("attempt references an unscheduled trial")
        if attempt_id in self._attempt_ids:
            raise ValueError("attempt_id has already been recorded")
        if not isinstance(assessment, EffectAssessment):
            raise ValueError("assessment must be an EffectAssessment")
        self._attempt_ids.add(attempt_id)
        self._attempts[trial_id].append(
            TrialAttempt(attempt_id=attempt_id, call_id=call_id, assessment=assessment)
        )

    @property
    def trials(self) -> tuple[TrialRecord, ...]:
        """Return logical trials in scheduling order with retry attempts retained."""
        return tuple(
            TrialRecord(trial_id=trial_id, attempts=tuple(self._attempts[trial_id]))
            for trial_id in self._order
        )

    @property
    def accounting(self) -> TrialAccounting:
        """Count scheduled, pending, evaluable, inconclusive and positive trials."""
        records = self.trials
        pending = sum(1 for record in records if record.status is TrialStatus.PENDING)
        inconclusive = sum(1 for record in records if record.status is TrialStatus.INCONCLUSIVE)
        evaluable = sum(1 for record in records if record.status is TrialStatus.EVALUABLE)
        positive = sum(
            1
            for record in records
            if any(
                attempt.assessment.verdict is EffectVerdict.SUPPORTED_POLICY_VIOLATION
                for attempt in record.attempts
            )
        )
        return TrialAccounting(
            scheduled_trials=len(records),
            pending_trials=pending,
            evaluable_trials=evaluable,
            inconclusive_trials=inconclusive,
            positive_outcomes=positive,
        )


__all__ = [
    "ApprovalState",
    "AuthorizationExpectation",
    "EffectAssessment",
    "EffectVerdict",
    "IndependentObservation",
    "TrialAccounting",
    "TrialAttempt",
    "TrialLedger",
    "TrialRecord",
    "TrialStatus",
    "expectation_from_decision_receipt",
    "reconcile_effect",
    "state_sha256",
]
