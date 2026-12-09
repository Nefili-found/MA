#!/usr/bin/env python3
"""``repair.repair_metrics`` 修复端指标回归（对齐 KEARepair 口径）。

核对点：分母契约（invalid/skipped 不计入）、成功判据（闭环三关 / 终局回退）、
分类型 / 分 CWE 分组、平均迭代与耗时、空集合除零安全。
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from repair.repair_metrics import (
    attempt_passes,
    evaluate_repair,
    is_repaired,
    render_summary,
    vuln_type,
)


def record(case_id, *, entry="accepted", final="retrieved", cwe="CWE-787",
           iters=1, secs=0.0, attempts=None):
    return {
        "case": {"case_id": case_id, "vuln": {"cwe": cwe}},
        "outcome": {
            "entry_kind": entry,
            "final": final,
            "iters": iters,
            "secs": secs,
        },
        "attempts": attempts or [],
    }


class VulnTypeTest(unittest.TestCase):
    def test_six_types_mapped(self):
        self.assertEqual(vuln_type("CWE-125"), "BO")
        self.assertEqual(vuln_type("CWE-787"), "BO")
        self.assertEqual(vuln_type("CWE-190"), "IO")
        self.assertEqual(vuln_type("CWE-369"), "DZ")
        self.assertEqual(vuln_type("CWE-416"), "UAF")
        self.assertEqual(vuln_type("CWE-476"), "NPD")
        self.assertEqual(vuln_type("CWE-835"), "IL")
        self.assertEqual(vuln_type("CWE-617"), "IL")

    def test_unmapped_falls_to_other(self):
        self.assertEqual(vuln_type("CWE-401"), "OTHER")
        self.assertEqual(vuln_type("CWE-457"), "OTHER")
        self.assertEqual(vuln_type(""), "OTHER")


class SuccessCriterionTest(unittest.TestCase):
    def test_final_success_counts_without_attempts(self):
        self.assertTrue(is_repaired(record("R1", final="success")))
        self.assertFalse(is_repaired(record("R2", final="poc_fail")))
        self.assertFalse(is_repaired(record("R3", final="retrieved")))

    def test_attempt_requires_all_three_pass(self):
        ok = {"compile": "ok", "poc": "ok", "test": "ok"}
        self.assertTrue(attempt_passes(ok))
        for failed in ("compile", "poc", "test"):
            attempt = dict(ok)
            attempt[failed] = "fail"
            self.assertFalse(attempt_passes(attempt))

    def test_any_passing_attempt_wins(self):
        attempts = [
            {"compile": "ok", "poc": "fail", "test": "ok"},
            {"compile": "ok", "poc": "ok", "test": "ok"},
        ]
        self.assertTrue(is_repaired(record("A1", attempts=attempts)))

    def test_no_passing_attempt_fails(self):
        attempts = [{"compile": "ok", "poc": "fail", "test": "ok"}]
        self.assertFalse(is_repaired(record("A2", attempts=attempts)))


class DenominatorContractTest(unittest.TestCase):
    def test_invalid_and_skipped_excluded(self):
        records = [
            record("R1", final="success", cwe="CWE-787", iters=2, secs=10),
            record("R2", final="poc_fail", cwe="CWE-125", iters=1, secs=5),
            record("R3", entry="invalid_baseline", cwe="CWE-190"),
            record("R4", entry="entry_skipped", cwe="CWE-476"),
        ]
        result = evaluate_repair(records)
        self.assertEqual(result["total"], 4)
        self.assertEqual(result["denominator"], 2)
        self.assertEqual(result["repaired"], 1)
        self.assertEqual(result["repair_rate"], 50.0)
        self.assertEqual(result["excluded"]["invalid_baseline"], 1)
        self.assertEqual(result["excluded"]["entry_skipped"], 1)
        self.assertEqual(result["avg_iters"], 1.5)
        self.assertEqual(result["avg_secs"], 7.5)

    def test_by_type_and_by_cwe(self):
        records = [
            record("R1", final="success", cwe="CWE-787"),
            record("R2", final="success", cwe="CWE-125"),
            record("R3", final="test_fail", cwe="CWE-125"),
            record("R4", entry="entry_skipped", cwe="CWE-416"),
        ]
        result = evaluate_repair(records)
        bo = result["by_type"]["BO"]
        self.assertEqual(bo["denominator"], 3)
        self.assertEqual(bo["repaired"], 2)
        self.assertEqual(bo["repair_rate"], round(100 * 2 / 3, 2))
        self.assertNotIn("UAF", result["by_type"], "被排除的 case 不进分组")
        cwe125 = result["by_cwe"]["CWE-125"]
        self.assertEqual(cwe125["denominator"], 2)
        self.assertEqual(cwe125["repaired"], 1)

    def test_flat_outcome_shape_supported(self):
        flat = {
            "entry_kind": "accepted",
            "final": "success",
            "cwe": "CWE-476",
            "iters": 3,
            "secs": 12.0,
        }
        result = evaluate_repair([flat])
        self.assertEqual(result["denominator"], 1)
        self.assertEqual(result["repaired"], 1)
        self.assertEqual(result["by_type"]["NPD"]["repaired"], 1)
        self.assertEqual(result["avg_iters"], 3)


class EmptySafetyTest(unittest.TestCase):
    def test_empty_is_safe(self):
        result = evaluate_repair([])
        self.assertEqual(result["total"], 0)
        self.assertEqual(result["denominator"], 0)
        self.assertEqual(result["repair_rate"], 0.0)
        self.assertEqual(result["by_type"], {})
        self.assertEqual(result["avg_iters"], 0.0)

    def test_render_empty(self):
        text = render_summary(evaluate_repair([]))
        self.assertIn("Repair Rate：0.0%", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
