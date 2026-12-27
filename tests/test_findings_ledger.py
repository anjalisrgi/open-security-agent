
"""Additional tests for findings ledger validation and deterministic output."""

import hashlib
import json
import unittest

from open_security_agent import findings_ledger


class FindingsLedgerTests(unittest.TestCase):
    def _ledger(self, findings=None):
        return {
            "schema": "open-security-agent/review-findings@1",
            "revision": "rev-test-100",
            "authorization": {
                "scope_id": "test-scope",
                "authorized_by": "security-lead",
                "window": "2026-12-01/2026-12-31",
            },
            "findings": [] if findings is None else findings,
        }

    def test_empty_ledger_returns_zero_counts(self):
        raw = json.dumps(self._ledger()).encode("utf-8")

        result = findings_ledger.validate_findings(
            raw, as_of="2026-12-15T12:00:00Z"
        )

        self.assertEqual(
            result["counts"],
            {"confirmed": 0, "needs-validation": 0, "rejected": 0},
        )
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["distinct_root_causes"], 0)
        self.assertEqual(result["authorization_gate"], "declared-in-window")

    def test_authorization_window_boundaries_are_inclusive(self):
        raw = json.dumps(self._ledger()).encode("utf-8")

        at_start = findings_ledger.validate_findings(
            raw, as_of="2026-12-01T00:00:00Z"
        )
        at_end = findings_ledger.validate_findings(
            raw, as_of="2026-12-31T23:59:59Z"
        )

        self.assertEqual(at_start["authorization_gate"], "declared-in-window")
        self.assertEqual(at_end["authorization_gate"], "declared-in-window")

    def test_duplicate_finding_ids_are_rejected(self):
        entries = [
            {
                "id": "F-001",
                "verdict": "rejected",
                "cwe": "CWE-89",
                "area": "input-and-output",
                "disproof_reason": "First review result.",
            },
            {
                "id": "F-001",
                "verdict": "rejected",
                "cwe": "CWE-89",
                "area": "input-and-output",
                "disproof_reason": "Second review result.",
            },
        ]
        raw = json.dumps(self._ledger(entries)).encode("utf-8")

        with self.assertRaisesRegex(ValueError, "Duplicate finding identifier"):
            findings_ledger.validate_findings(
                raw, as_of="2026-12-15T12:00:00Z"
            )

    def test_unsupported_verdict_is_rejected(self):
        entries = [{
            "id": "F-002",
            "verdict": "pending",
            "cwe": "CWE-89",
            "area": "input-and-output",
        }]
        raw = json.dumps(self._ledger(entries)).encode("utf-8")

        with self.assertRaisesRegex(ValueError, "unsupported verdict"):
            findings_ledger.validate_findings(
                raw, as_of="2026-12-15T12:00:00Z"
            )

    def test_ledger_hash_is_deterministic(self):
        raw = json.dumps(self._ledger()).encode("utf-8")

        first = findings_ledger.validate_findings(
            raw, as_of="2026-12-15T12:00:00Z"
        )
        second = findings_ledger.validate_findings(
            raw, as_of="2026-12-15T12:00:00Z"
        )

        expected_hash = hashlib.sha256(raw).hexdigest()
        self.assertEqual(first["ledger_sha256"], expected_hash)
        self.assertEqual(second["ledger_sha256"], expected_hash)


if __name__ == "__main__":
    unittest.main()
