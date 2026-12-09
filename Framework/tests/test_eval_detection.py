#!/usr/bin/env python3
"""``tools.eval_detection`` 检测端指标回归（对齐 ReasonVul 口径）。

测试只核对：计数对不对、指标数值对不对、空集合/缺失样本会不会除零。
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tools.eval_detection import (
    classification_metrics,
    confusion_matrix,
    evaluate_jsonl,
    normalize_pair,
    normalize_sample,
    pair_accuracy,
)
from tools.run_eval_detection import _sample_verdict, _stratify


def sample(label, pred, cwe="CWE-125", sid="x"):
    return {"id": sid, "label": label, "pred": pred, "cwe": cwe}


class NormalizeTest(unittest.TestCase):
    def test_label_target_both_supported(self):
        self.assertEqual(normalize_sample({"label": 1, "pred": "accept"})["label"], 1)
        self.assertEqual(normalize_sample({"target": 0, "pred": "reject"})["label"], 0)

    def test_verdict_maps_to_binary(self):
        row = {"label": 1, "verdict": "accept"}
        self.assertEqual(normalize_sample(row)["pred"], 1)
        for verdict in ("reject", "challenge", "uncertain"):
            self.assertEqual(normalize_sample({"label": 0, "verdict": verdict})["pred"], 0)

    def test_missing_value_is_none(self):
        self.assertIsNone(normalize_sample({"label": 1})["pred"])
        self.assertIsNone(normalize_sample({"pred": 1})["label"])

    def test_pair_normalization_fixes_labels(self):
        pair = normalize_pair({
            "pair_id": "P1",
            "vul": {"pred": "accept"},
            "fixed": {"pred": "reject"},
        })
        self.assertEqual(pair["vul"]["label"], 1)
        self.assertEqual(pair["fixed"]["label"], 0)
        self.assertEqual(pair["vul"]["pred"], 1)
        self.assertEqual(pair["fixed"]["pred"], 0)


class ConfusionTest(unittest.TestCase):
    def test_counts(self):
        samples = [
            sample(1, 1),   # TP
            sample(0, 1),   # FP
            sample(0, 0),   # TN
            sample(1, 0),   # FN
        ]
        cm = confusion_matrix(samples)
        self.assertEqual(cm, {"TP": 1, "FP": 1, "TN": 1, "FN": 1})

    def test_missing_samples_excluded(self):
        samples = [sample(1, 1), {"label": None, "pred": 1}, sample(0, 0)]
        cm = confusion_matrix(samples)
        self.assertEqual(cm["TP"], 1)
        self.assertEqual(cm["TN"], 1)
        self.assertEqual(cm["FP"], 0)
        self.assertEqual(cm["FN"], 0)


class MetricsTest(unittest.TestCase):
    def test_known_confusion_metrics(self):
        samples = [sample(1, 1), sample(0, 1), sample(0, 0), sample(1, 0)]
        m = classification_metrics(samples)
        self.assertEqual(m["n"], 4)
        self.assertEqual(m["accuracy"], 50.0)
        self.assertEqual(m["precision"], 50.0)
        self.assertEqual(m["recall"], 50.0)
        self.assertEqual(m["f1"], 50.0)
        self.assertEqual(m["fpr"], 50.0)

    def test_all_positive_no_false_positive(self):
        samples = [sample(1, 1), sample(1, 1), sample(0, 0)]
        m = classification_metrics(samples)
        self.assertEqual(m["precision"], 100.0)
        self.assertEqual(m["recall"], 100.0)
        self.assertEqual(m["fpr"], 0.0)

    def test_empty_is_safe(self):
        m = classification_metrics([])
        self.assertEqual(m["n"], 0)
        for key in ("accuracy", "precision", "recall", "f1", "fpr"):
            self.assertEqual(m[key], 0.0)


class PairAccuracyTest(unittest.TestCase):
    def test_only_correct_pair_counts(self):
        pairs = [
            normalize_pair({"vul": {"pred": 1}, "fixed": {"pred": 0}}),  # 对
            normalize_pair({"vul": {"pred": 0}, "fixed": {"pred": 0}}),  # 漏报
            normalize_pair({"vul": {"pred": 1}, "fixed": {"pred": 1}}),  # 误报
        ]
        result = pair_accuracy(pairs)
        self.assertEqual(result["pairs"], 3)
        self.assertEqual(result["correct"], 1)
        self.assertEqual(result["pair_acc"], round(100 * 1 / 3, 2))

    def test_pair_with_missing_pred_excluded(self):
        pairs = [
            normalize_pair({"vul": {"pred": 1}, "fixed": {"pred": 0}}),
            normalize_pair({"vul": {}, "fixed": {"pred": 0}}),
        ]
        result = pair_accuracy(pairs)
        self.assertEqual(result["pairs"], 1)
        self.assertEqual(result["correct"], 1)

    def test_empty_pair_safe(self):
        result = pair_accuracy([])
        self.assertEqual(result["pairs"], 0)
        self.assertEqual(result["pair_acc"], 0.0)


class LoadJsonlTest(unittest.TestCase):
    def test_single_label_jsonl(self):
        rows = [
            {"id": 1, "label": 1, "verdict": "accept"},
            {"id": 2, "label": 0, "verdict": "uncertain"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cases.jsonl"
            path.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
            result = evaluate_jsonl(path, paired=False)
            cls = result["classification"]
            self.assertEqual(cls["n"], 2)
            self.assertEqual(cls["tp"], 1)
            self.assertEqual(cls["tn"], 1)

    def test_paired_jsonl(self):
        rows = [
            {"pair_id": "P1", "vul": {"pred": 1}, "fixed": {"pred": 0}},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pairs.jsonl"
            path.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
            result = evaluate_jsonl(path, paired=True)
            self.assertEqual(result["pair"]["correct"], 1)


class StratifyTest(unittest.TestCase):
    def test_group_each_takes_n(self):
        rows = [
            {"label": 0, "id": "n1"}, {"label": 1, "id": "p1"},
            {"label": 0, "id": "n2"}, {"label": 1, "id": "p2"},
            {"label": 1, "id": "p3"},
        ]
        out = _stratify(rows, lambda r: r["label"], 1)
        ids = {r["id"] for r in out}
        self.assertEqual(ids, {"n1", "p1"})

    def test_n_zero_returns_all(self):
        rows = [{"label": 0, "id": "a"}, {"label": 1, "id": "b"}]
        self.assertEqual(_stratify(rows, lambda r: r["label"], 0), rows)

    def test_order_preserved_within_group(self):
        rows = [{"label": 1, "id": "p1"}, {"label": 1, "id": "p2"}, {"label": 0, "id": "n1"}]
        out = _stratify(rows, lambda r: r["label"], 2)
        self.assertEqual([r["id"] for r in out], ["p1", "p2", "n1"])


class SampleVerdictTest(unittest.TestCase):
    def test_any_accept_wins(self):
        findings = [{"verdict": "reject"}, {"verdict": "accept"}, {"verdict": "uncertain"}]
        self.assertEqual(_sample_verdict(findings), "accept")

    def test_negative_priority_without_accept(self):
        self.assertEqual(_sample_verdict([{"verdict": "challenge"}, {"verdict": "reject"}]), "reject")
        self.assertEqual(_sample_verdict([{"verdict": "challenge"}, {"verdict": "uncertain"}]), "challenge")
        self.assertEqual(_sample_verdict([{"verdict": "uncertain"}]), "uncertain")

    def test_empty_is_uncertain(self):
        self.assertEqual(_sample_verdict([]), "uncertain")


if __name__ == "__main__":
    unittest.main(verbosity=2)
