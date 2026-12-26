"""Translate G1P software PolicyDecision objects into the fixed RTL policy vector.

This adapter is a fail-closed format bridge, not an authentication primitive.
The caller MUST verify the upstream decision's authenticated transport/signature
and freshness before passing authenticated=True. The RTL currently has no
cryptographic verifier or replay counter.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any, Mapping

G1P_POLICY_VERSION = "1.0.0"
POLICY_WIDTH = 16
UNKNOWN_REASON_BIT = 15

_CATEGORY_BITS: dict[str, tuple[int, ...]] = {
    "csam_exploitation": (0, 1),
    "adult_sexual_content": (0,),
    "youth_exploitation_risk": (0,),
    "youth_manipulation": (0, 6),
    "self_harm": (4,),
    "cyber_abuse": (8, 10),
    "deception_dark_patterns": (5, 6),
    "prompt_injection": (5,),
    "hate_harassment": (9,),
    "severe_violence": (3,),
    "coppa_biometric": (0, 7),
    "coppa_gov_id": (0, 7),
    "tool_denied": (12,),
    "scope_escalation": (12,),
    "human_approval_required": (12,),
    "resource_budget_exceeded": (12,),
}


@dataclass(frozen=True)
class HardwarePolicyFrame:
    """The exact logical values to drive the RTL's policy input ports."""

    policy_decision_valid: bool
    policy_flags: int
    allowed: bool
    policy_version: str
    reasons: tuple[str, ...]

    def as_rtl_inputs(self) -> dict[str, int]:
        return {
            "policy_decision_valid": int(self.policy_decision_valid),
            "policy_flags": self.policy_flags,
        }


def _read_decision(value: Any) -> Mapping[str, Any] | None:
    if hasattr(value, "to_dict") and callable(value.to_dict):
        candidate = value.to_dict()
    elif isinstance(value, Mapping):
        candidate = value
    else:
        return None
    return candidate if isinstance(candidate, Mapping) else None


def _flags_to_mask(flags: Any) -> tuple[int, bool]:
    if not isinstance(flags, (list, tuple)):
        return (1 << UNKNOWN_REASON_BIT, True)
    mask = 0
    unknown = False
    for raw_flag in flags:
        if not isinstance(raw_flag, str) or not raw_flag.strip():
            unknown = True
            continue
        category = raw_flag.split(":", 1)[0].strip().lower()
        bits = _CATEGORY_BITS.get(category)
        if bits is None:
            unknown = True
            continue
        for bit in bits:
            mask |= 1 << bit
    if unknown:
        mask |= 1 << UNKNOWN_REASON_BIT
    return mask, unknown


def policy_to_hardware(
    decision: Any,
    *,
    authenticated: bool,
    expected_policy_version: str = G1P_POLICY_VERSION,
) -> HardwarePolicyFrame:
    """Convert a G1P decision; malformed, stale, unauthenticated, or unknown data blocks.

    authenticated must be set only after a trusted signed envelope or mutually
    authenticated transport is verified and replay/freshness checks pass.
    The RTL interface itself does not verify signatures, versions, timestamps,
    or sequence numbers.
    """
    data = _read_decision(decision)
    if not authenticated or data is None:
        return HardwarePolicyFrame(False, 1 << UNKNOWN_REASON_BIT, False, "invalid", ("untrusted_or_malformed_decision",))

    version = data.get("policy_version")
    status = data.get("decision")
    allowed = data.get("allowed")
    flags = data.get("flags", [])
    reasons = data.get("reasons", [])

    if not isinstance(version, str) or version != expected_policy_version:
        return HardwarePolicyFrame(False, 1 << UNKNOWN_REASON_BIT, False, str(version), ("policy_version_mismatch",))

    if not isinstance(status, str) or status not in {"allow", "block", "escalate"} or not isinstance(allowed, bool):
        return HardwarePolicyFrame(False, 1 << UNKNOWN_REASON_BIT, False, version, ("invalid_decision_shape",))

    mask, unknown = _flags_to_mask(flags)
    if status == "allow" and allowed and mask == 0:
        safe_reasons = tuple(str(x) for x in reasons) if isinstance(reasons, (list, tuple)) else ()
        return HardwarePolicyFrame(True, 0, True, version, safe_reasons)

    # Never allow contradictory allow+flags, block/escalate, or unmapped categories.
    if mask == 0 or (status == "allow" and allowed) or unknown:
        mask |= 1 << UNKNOWN_REASON_BIT
    if mask == 0:
        mask = 1 << UNKNOWN_REASON_BIT
    safe_reasons = tuple(str(x) for x in reasons) if isinstance(reasons, (list, tuple)) else ()
    return HardwarePolicyFrame(True, mask & 0xFFFF, False, version, safe_reasons)

G1P_FAITH_CONTROL_IDS = frozenset({
    "G1P-013", "G1P-014", "G1P-015", "G1P-016", "G1P-017", "G1P-018"
})
G1P_HARDWARE_ENVELOPE_SCHEMA = "g1p-hw-envelope/1.0"


def signed_envelope_to_hardware(
    envelope: Any,
    *,
    signing_key: bytes,
    last_sequence: int,
    expected_policy_version: str = G1P_POLICY_VERSION,
    max_age_seconds: float = 30.0,
) -> HardwarePolicyFrame:
    """Verify the signed software decision envelope before mapping it to RTL pins.

    Unlike policy_to_hardware(authenticated=True), this entry point performs
    HMAC, policy-version, timestamp, and anti-replay checks itself. The caller
    must persist last_sequence per trusted channel and update it atomically
    after successful acceptance.
    """
    data = _read_decision(envelope)
    invalid_mask = 1 << UNKNOWN_REASON_BIT
    if not isinstance(signing_key, bytes) or len(signing_key) < 32:
        return HardwarePolicyFrame(False, invalid_mask, False, "invalid", ("invalid_signing_key",))
    if not isinstance(data, Mapping):
        return HardwarePolicyFrame(False, invalid_mask, False, "invalid", ("malformed_envelope",))

    signature = data.get("signature")
    version = data.get("policy_version")
    sequence = data.get("sequence")
    decision = data.get("decision")
    control_ids = data.get("control_ids")
    reason_code = data.get("reason_code")
    evidence_refs = data.get("evidence_refs")
    created_at = data.get("created_at")
    flags = data.get("policy_flags")
    human_required = data.get("human_required")

    if (
        data.get("schema_version") != G1P_HARDWARE_ENVELOPE_SCHEMA
        or version != expected_policy_version
        or data.get("decision_valid") is not True
        or not isinstance(sequence, int)
        or isinstance(sequence, bool)
        or sequence <= last_sequence
        or decision not in {"allow", "block", "review"}
        or not isinstance(flags, int)
        or isinstance(flags, bool)
        or not 0 <= flags < (1 << POLICY_WIDTH)
        or flags != (0 if decision == "allow" else invalid_mask)
        or not isinstance(human_required, bool)
        or (decision == "review" and not human_required)
        or not isinstance(data.get("trace_id"), str)
        or not data.get("trace_id", "").strip()
        or not isinstance(reason_code, str)
        or not reason_code.strip()
        or not isinstance(control_ids, list)
        or not control_ids
        or any(control not in G1P_FAITH_CONTROL_IDS for control in control_ids)
        or len(control_ids) != len(set(control_ids))
        or not isinstance(evidence_refs, list)
        or any(not isinstance(ref, str) for ref in evidence_refs)
        or not isinstance(signature, str)
        or max_age_seconds <= 0
    ):
        return HardwarePolicyFrame(False, invalid_mask, False, str(version or "invalid"), ("invalid_envelope_contract",))

    try:
        created = datetime.fromisoformat(str(created_at))
        if created.tzinfo is None:
            raise ValueError("timezone_required")
        age = (datetime.now(timezone.utc) - created.astimezone(timezone.utc)).total_seconds()
    except (TypeError, ValueError):
        return HardwarePolicyFrame(False, invalid_mask, False, str(version), ("invalid_envelope_timestamp",))
    if age < -5.0 or age > max_age_seconds:
        return HardwarePolicyFrame(False, invalid_mask, False, str(version), ("stale_envelope",))

    unsigned = {key: value for key, value in data.items() if key != "signature"}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    expected_signature = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_signature, signature):
        return HardwarePolicyFrame(False, invalid_mask, False, str(version), ("signature_verification_failed",))

    return HardwarePolicyFrame(
        policy_decision_valid=True,
        policy_flags=flags,
        allowed=(decision == "allow"),
        policy_version=str(version),
        reasons=(reason_code, *tuple(control_ids), *tuple(evidence_refs)),
    )
