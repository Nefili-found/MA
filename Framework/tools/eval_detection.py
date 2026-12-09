#!/usr/bin/env python3
"""检测端评测指标模块（对齐 ReasonVul 口径）。

对标论文
--------
Peng 等，*Three Heads Are Better Than One: A Multi-perspective Reasoning
Framework for Enhanced Vulnerability Detection*（FSE 2026）。

论文主指标是 **PairAcc（成对准确率）**：一对 ``(vulnerable, fixed)`` 只有当
漏洞版预测为 1 **且** 修复版预测为 0 时才算正确；同时报告 Accuracy / Precision /
Recall / F1 / FPR。

判定口径
--------
检测端一条 finding 的 ``verdict`` ∈ {accept, reject, challenge, uncertain}：

* 预测为 1（认定有漏洞）：``verdict == "accept"``；
* 预测为 0（判为干净/存疑）：``reject`` / ``challenge`` / ``uncertain``。

真值字段兼容 PrimeVul 的 ``target`` 与本地 ``test_cases.jsonl`` 的 ``label``。

本模块只做**纯计算 + 加载**，不跑模型、不写产物；除零安全（空集合返回 0.0）。

用法::

    python tools/eval_detection.py --cases test_data/test_cases.jsonl
    python tools/eval_detection.py --cases pairs.jsonl --pairs
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent

#: 判为“有漏洞”的 verdict；其余一律按 0（保守：存疑不算检出）。
POSITIVE_VERDICT = "accept"

#: 真值候选字段（按优先级）。
LABEL_KEYS = ("label", "target")
#: 预测候选字段（按优先级）。
PRED_KEYS = ("pred", "verdict")


# --------------------------------------------------------------------------- #
# 归一化
# --------------------------------------------------------------------------- #

def _to_binary(value: Any) -> Optional[int]:
    """把 0/1、bool、``"accept"`` 等归一为 0/1；不可识别返回 ``None``。"""
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return 1 if value >= 1 else 0
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "accept", "vuln", "vulnerable"):
        return 1
    if text in ("0", "false", "no", "reject", "challenge", "uncertain", "fixed", "benign", "clean"):
        return 0
    return None


def _pick(row: Dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in row and row[key] is not None:
            return row[key]
    return None


def normalize_sample(row: Dict[str, Any]) -> Dict[str, Any]:
    """归一化一条单标签样本。

    返回 ``{id, label, pred, cwe}``；``label``/``pred`` 解析不出来时为 ``None``，
    由上层在统计前剔除。
    """
    label = _to_binary(_pick(row, LABEL_KEYS))
    pred = _to_binary(_pick(row, PRED_KEYS))
    return {
        "id": row.get("id") or row.get("idx") or row.get("case_id") or "",
        "label": label,
        "pred": pred,
        "cwe": row.get("cwe") or "",
    }


def normalize_pair(row: Dict[str, Any]) -> Dict[str, Any]:
    """归一化一对 ``(vulnerable, fixed)`` 样本。

    真值固定：漏洞版 label=1，修复版 label=0。预测取自 ``vul.pred``/``vul.verdict``
    与 ``fixed.pred``/``fixed.verdict``。
    """
    vul_raw = row.get("vul") or row.get("vulnerable") or {}
    fix_raw = row.get("fixed") or row.get("fixed_file") or {}
    vul = {"label": 1, "pred": _to_binary(_pick(vul_raw, PRED_KEYS))}
    fixed = {"label": 0, "pred": _to_binary(_pick(fix_raw, PRED_KEYS))}
    return {
        "pair_id": row.get("pair_id") or row.get("case_id") or "",
        "vul": vul,
        "fixed": fixed,
    }


# --------------------------------------------------------------------------- #
# 分类指标
# --------------------------------------------------------------------------- #

def _safe_div(numerator: float, denominator: float) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def confusion_matrix(samples: List[Dict[str, Any]]) -> Dict[str, int]:
    """统计 TP/FP/TN/FN；label/pred 缺失的样本不计入。"""
    tp = fp = tn = fn = 0
    for s in samples:
        label, pred = s.get("label"), s.get("pred")
        if label is None or pred is None:
            continue
        if label == 1 and pred == 1:
            tp += 1
        elif label == 0 and pred == 1:
            fp += 1
        elif label == 0 and pred == 0:
            tn += 1
        elif label == 1 and pred == 0:
            fn += 1
    return {"TP": tp, "FP": fp, "TN": tn, "FN": fn}


def classification_metrics(samples: List[Dict[str, Any]]) -> Dict[str, Any]:
    """二分类指标（百分比，保留两位）。

    Accuracy = (TP+TN)/N；Precision = TP/(TP+FP)；Recall = TP/(TP+FN)；
    F1 = 2·P·R/(P+R)；FPR = FP/(FP+TN)。
    """
    cm = confusion_matrix(samples)
    tp, fp, tn, fn = cm["TP"], cm["FP"], cm["TN"], cm["FN"]
    n = tp + fp + tn + fn
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * precision * recall, precision + recall) if (precision + recall) else 0.0
    return {
        "n": n,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": round(100 * _safe_div(tp + tn, n), 2),
        "precision": round(100 * precision, 2),
        "recall": round(100 * recall, 2),
        "f1": round(100 * f1, 2),
        "fpr": round(100 * _safe_div(fp, fp + tn), 2),
    }


# --------------------------------------------------------------------------- #
# 成对指标
# --------------------------------------------------------------------------- #

def pair_accuracy(pairs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """PairAcc：漏洞版预测 1 且修复版预测 0 的成对比例。

    任一预测缺失的 pair 不计入分母。
    """
    total = correct = 0
    for p in pairs:
        vul_pred = p["vul"].get("pred")
        fix_pred = p["fixed"].get("pred")
        if vul_pred is None or fix_pred is None:
            continue
        total += 1
        if vul_pred == 1 and fix_pred == 0:
            correct += 1
    return {
        "pairs": total,
        "correct": correct,
        "pair_acc": round(100 * _safe_div(correct, total), 2),
    }


def evaluate(samples: List[Dict[str, Any]],
             pairs: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """汇总单标签分类指标与成对 PairAcc。"""
    result: Dict[str, Any] = {"classification": classification_metrics(samples)}
    if pairs is not None:
        result["pair"] = pair_accuracy(pairs)
    return result


# --------------------------------------------------------------------------- #
# 加载
# --------------------------------------------------------------------------- #

def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rows.append(json.loads(line))
    return rows


def evaluate_jsonl(path: Path, *, paired: bool = False) -> Dict[str, Any]:
    """读入一个 jsonl 并算出指标。

    ``paired=False``：每行单标签（``label``/``target`` + ``pred``/``verdict``）。
    ``paired=True``：每行一对（``vul``/``fixed``）。
    """
    rows = load_jsonl(path)
    if paired:
        pairs = [normalize_pair(r) for r in rows]
        return evaluate([], pairs)
    samples = [normalize_sample(r) for r in rows]
    return evaluate(samples)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def _render_summary(result: Dict[str, Any]) -> str:
    lines: List[str] = []
    cls = result.get("classification")
    if cls and cls["n"]:
        lines.append("=== 二分类指标 ===")
        lines.append(f"n={cls['n']}  TP={cls['tp']}  FP={cls['fp']}  "
                     f"TN={cls['tn']}  FN={cls['fn']}")
        lines.append(f"Accuracy={cls['accuracy']}  Precision={cls['precision']}  "
                     f"Recall={cls['recall']}  F1={cls['f1']}  FPR={cls['fpr']}")
    pair = result.get("pair")
    if pair and pair["pairs"]:
        lines.append("=== 成对指标 ===")
        lines.append(f"pairs={pair['pairs']}  correct={pair['correct']}  "
                     f"PairAcc={pair['pair_acc']}")
    if not lines:
        lines.append("无可统计样本（label/pred 缺失）。")
    return "\n".join(lines)


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cases", default=str(ROOT / "test_data" / "test_cases.jsonl"))
    parser.add_argument("--pairs", action="store_true", help="输入为成对 jsonl（vul/fixed）")
    parser.add_argument("--json", action="store_true", help="输出原始 JSON")
    args = parser.parse_args(argv)

    path = Path(args.cases)
    if not path.exists():
        raise SystemExit(f"缺评测集：{path}")

    result = evaluate_jsonl(path, paired=args.pairs)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(_render_summary(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
