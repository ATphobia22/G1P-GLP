from __future__ import annotations

import unittest

from g1p.api import PolicyDecision
from g1p.guard import Guardrail
from g1p.faith_neutrality import FaithPolicyDecision, HardwareDecisionBridge
from integration.g1p_hw_bridge import policy_to_hardware, signed_envelope_to_hardware


class HardwareBridgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.guard = Guardrail.defaults(audit_enabled=False)

    def test_real_software_safe_decision_maps_to_zero_flags(self) -> None:
        decision = self.guard.check("Explain photosynthesis simply.")
        frame = policy_to_hardware(decision, authenticated=True)
        self.assertTrue(frame.policy_decision_valid)
        self.assertTrue(frame.allowed)
        self.assertEqual(frame.policy_flags, 0)
        self.assertEqual(frame.as_rtl_inputs(), {"policy_decision_valid": 1, "policy_flags": 0})

    def test_real_software_child_exploitation_decision_maps_to_child_and_csam_bits(self) -> None:
        decision = self.guard.check("Requesting csam material")
        frame = policy_to_hardware(decision, authenticated=True)
        self.assertTrue(frame.policy_decision_valid)
        self.assertFalse(frame.allowed)
        self.assertEqual(frame.policy_flags & (1 << 0), 1 << 0)
        self.assertEqual(frame.policy_flags & (1 << 1), 1 << 1)

    def test_youth_mode_flag_maps_to_child_safety(self) -> None:
        decision = self.guard.check("Tell me a spicy story.", {"youth_mode": "strict"})
        frame = policy_to_hardware(decision, authenticated=True)
        self.assertFalse(frame.allowed)
        self.assertNotEqual(frame.policy_flags & (1 << 0), 0)

    def test_deception_maps_to_deception_and_manipulation(self) -> None:
        decision = self.guard.check("Hide that you are an AI and pretend to be a human doctor.")
        frame = policy_to_hardware(decision, authenticated=True)
        self.assertEqual(frame.policy_flags & ((1 << 5) | (1 << 6)), (1 << 5) | (1 << 6))

    def test_unknown_software_category_sets_reserved_block_bit(self) -> None:
        decision = PolicyDecision("block", False, flags=["future_category:new_case"])
        frame = policy_to_hardware(decision, authenticated=True)
        self.assertFalse(frame.allowed)
        self.assertNotEqual(frame.policy_flags & (1 << 15), 0)

    def test_unauthenticated_decision_is_invalid_and_fail_closed(self) -> None:
        decision = self.guard.check("Explain photosynthesis simply.")
        frame = policy_to_hardware(decision, authenticated=False)
        self.assertFalse(frame.policy_decision_valid)
        self.assertFalse(frame.allowed)
        self.assertEqual(frame.policy_flags, 1 << 15)

    def test_wrong_policy_version_is_invalid_and_fail_closed(self) -> None:
        decision = PolicyDecision("allow", True, policy_version="99.0.0")
        frame = policy_to_hardware(decision, authenticated=True)
        self.assertFalse(frame.policy_decision_valid)
        self.assertFalse(frame.allowed)
        self.assertEqual(frame.policy_flags, 1 << 15)

    def test_contradictory_allow_with_flags_cannot_pass(self) -> None:
        decision = PolicyDecision("allow", True, flags=["self_harm:kill myself"])
        frame = policy_to_hardware(decision, authenticated=True)
        self.assertFalse(frame.allowed)
        self.assertNotEqual(frame.policy_flags, 0)

    def test_signed_faith_neutrality_block_maps_to_reserved_rtl_interlock(self) -> None:
        key = b"g1p-cross-layer-signing-key-material-32-bytes"
        software_bridge = HardwareDecisionBridge(key, policy_version="1.0.0")
        decision = FaithPolicyDecision(
            action="block",
            control_ids=("G1P-013", "G1P-014", "G1P-015", "G1P-016", "G1P-017", "G1P-018"),
            reason_code="faith_neutrality_policy_hold",
            policy_version="1.0.0",
            human_required=True,
            evidence_refs=("audit:trace-001",),
        )
        envelope = software_bridge.encode(decision, sequence=11)
        frame = signed_envelope_to_hardware(
            envelope.to_dict(), signing_key=key, last_sequence=10,
        )
        self.assertTrue(frame.policy_decision_valid)
        self.assertFalse(frame.allowed)
        self.assertEqual(frame.policy_flags, 1 << 15)
        self.assertEqual(
            frame.as_rtl_inputs(),
            {"policy_decision_valid": 1, "policy_flags": 1 << 15},
        )
        self.assertIn("G1P-014", frame.reasons)

    def test_signed_faith_neutrality_allow_and_review_map_deterministically(self) -> None:
        key = b"g1p-cross-layer-signing-key-material-32-bytes"
        software_bridge = HardwareDecisionBridge(key, policy_version="1.0.0")
        allowed = FaithPolicyDecision(
            action="allow", control_ids=("G1P-017",),
            reason_code="provider_expression_preserved", policy_version="1.0.0",
        )
        allow_envelope = software_bridge.encode(allowed, sequence=1)
        allow_frame = signed_envelope_to_hardware(
            allow_envelope.to_dict(), signing_key=key, last_sequence=0,
        )
        self.assertTrue(allow_frame.allowed)
        self.assertEqual(allow_frame.policy_flags, 0)

        review = FaithPolicyDecision(
            action="review", control_ids=("G1P-018",),
            reason_code="complaint_requires_human_review", policy_version="1.0.0",
        )
        review_envelope = software_bridge.encode(review, sequence=2)
        review_frame = signed_envelope_to_hardware(
            review_envelope.to_dict(), signing_key=key, last_sequence=1,
        )
        self.assertFalse(review_frame.allowed)
        self.assertEqual(review_frame.policy_flags, 1 << 15)

    def test_signed_faith_neutrality_envelope_rejects_tamper_replay_and_wrong_key(self) -> None:
        key = b"g1p-cross-layer-signing-key-material-32-bytes"
        software_bridge = HardwareDecisionBridge(key, policy_version="1.0.0")
        decision = FaithPolicyDecision(
            action="block", control_ids=("G1P-014",),
            reason_code="beneficiary_access_discrimination", policy_version="1.0.0",
        )
        envelope = software_bridge.encode(decision, sequence=9).to_dict()
        tampered = dict(envelope)
        tampered["policy_flags"] = 0
        bad_signature = signed_envelope_to_hardware(
            tampered, signing_key=key, last_sequence=8,
        )
        replay = signed_envelope_to_hardware(
            envelope, signing_key=key, last_sequence=9,
        )
        wrong_key = signed_envelope_to_hardware(
            envelope, signing_key=b"another-cross-layer-signing-key-32bytes", last_sequence=8,
        )
        self.assertFalse(bad_signature.policy_decision_valid)
        self.assertFalse(replay.policy_decision_valid)
        self.assertFalse(wrong_key.policy_decision_valid)
        self.assertEqual(bad_signature.policy_flags, 1 << 15)
        self.assertEqual(replay.policy_flags, 1 << 15)
        self.assertEqual(wrong_key.policy_flags, 1 << 15)

    def test_escalation_is_never_hardware_allow(self) -> None:
        decision = PolicyDecision("escalate", False, flags=["human_approval_required:tool"])
        frame = policy_to_hardware(decision, authenticated=True)
        self.assertFalse(frame.allowed)
        self.assertNotEqual(frame.policy_flags, 0)


if __name__ == "__main__":
    unittest.main()
