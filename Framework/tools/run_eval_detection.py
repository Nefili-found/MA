#!/usr/bin/env python3
"""检测端评测跑批：逐条跑扫描链路，回填 verdict 并汇总指标。

覆盖两份评测集
--------------
* **单标签** ``test_data/test_cases.jsonl``：每行 ``{id, func, label, cwe, ...}``，
  出 Accuracy / Precision / Recall / F1 / FPR。
* **成对** ``test_data/repair_eval_cases.jsonl``：每行 ``{case_id, vul_file, fixed_file, cwe}``，
  漏洞版与修复版各跑一遍，出 PairAcc。

样本级判定口径（与 ``tools/eval_detection.py`` 一致）
------------------------------------------------------
* 预测为 1（认定有漏洞）：该文件**存在任一** finding ``verdict == "accept"``；
* 预测为 0：其余（reject / challenge / uncertain 或无 finding）。

本脚本同进程复用 ``build_graph()``（只建一次），逐条 ``scan_one``，不重复起子进程。
产物写到 ``output/eval/``，可重复运行（已有报告的条目跳过）。

用法::

    python tools/run_eval_detection.py --sample-n 4        # 分层抽样：label/CWE 各取 4 条
    python tools/run_eval_detection.py --limit 4           # 顺序抽样：两集各跑前 4 条
    python tools/run_eval_detection.py --single-only       # 只跑单标签集
    python tools/run_eval_detection.py --pairs-only       # 只跑成对集
    python tools/run_eval_detection.py                    # 全量
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from graph import build_graph  # noqa: E402
from main import read_code, scan_one  # noqa: E402
from tools import eval_detection  # noqa: E402

SINGLE_CASES = ROOT / "test_data" / "test_cases.jsonl"
PAIR_CASES = ROOT / "test_data" / "repair_eval_cases.jsonl"
EVAL_DIR = ROOT / "output" / "eval"
SINGLE_OUT = EVAL_DIR / "single_label.jsonl"
PAIR_OUT = EVAL_DIR / "pairs.jsonl"
METRICS_OUT = EVAL_DIR / "metrics.json"

#: 临时源码目录（单标签集只有 func 字符串，落成 .c 再扫）。
SRC_DIR = EVAL_DIR / "_src"


def _load_rows(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def _sample_verdict(findings: List[Dict[str, Any]]) -> str:
    """样本级 verdict：任一 accept 即 accept，否则取最强负向（无 finding 记 uncertain）。"""
    verdicts = [str(f.get("verdict") or "") for f in findings]
    if any(v == "accept" for v in verdicts):
        return "accept"
    if any(v == "reject" for v in verdicts):
        return "reject"
    if any(v == "challenge" for v in verdicts):
        return "challenge"
    return "uncertain"


def _run_file(app: Any, target: Path, *, case_id: str, repo: str, slice_start: int,
              timeout: Optional[float] = None) -> Dict[str, Any]:
    """扫单个文件，返回 ``{verdict, n_findings, secs, error}``。"""
    started = time.time()
    code = read_code(target)
    result = scan_one(
        app=app, target=target, code=code, case_id=case_id,
        repo=repo, commit="", repo_root=str(ROOT), slice_start=slice_start,
    )
    findings = (result.get("final_report") or {}).get("findings", [])
    return {
        "verdict": _sample_verdict(findings),
        "n_findings": len(findings),
        "secs": round(time.time() - started, 1),
        "error": None,
    }


def _load_existing(path: Path, key: str) -> Dict[str, Dict[str, Any]]:
    if not path.exists():
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rec = json.loads(line)
            out[str(rec.get(key))] = rec
    return out


def _stratify(rows: List[Dict[str, Any]], key_fn: Any, n: int) -> List[Dict[str, Any]]:
    """按 ``key_fn`` 分组，每组各取前 ``n`` 条；保持原顺序，避免顺序截断全落同类。"""
    if not n:
        return rows
    groups: Dict[Any, List[Dict[str, Any]]] = {}
    for row in rows:
        groups.setdefault(key_fn(row), []).append(row)
    picked: List[Dict[str, Any]] = []
    for group in groups.values():
        picked.extend(group[:n])
    return picked


def run_single(rows: List[Dict[str, Any]], *, limit: int = 0, sample_n: int = 0) -> List[Dict[str, Any]]:
    app = build_graph()
    SRC_DIR.mkdir(parents=True, exist_ok=True)
    if sample_n:
        rows = _stratify(rows, lambda r: r.get("label", r.get("target")), sample_n)
    elif limit:
        rows = rows[:limit]
    existing = _load_existing(SINGLE_OUT, "id")
    records: List[Dict[str, Any]] = []
    for index, row in enumerate(rows, start=1):
        sid = str(row.get("id") or row.get("case_id") or index)
        if sid in existing:
            records.append(existing[sid])
            continue
        src = SRC_DIR / f"{sid}.c"
        if not src.exists():
            src.write_text(str(row.get("func") or ""), encoding="utf-8")
        try:
            outcome = _run_file(app, src, case_id=sid, repo=str(row.get("source") or ""),
                                slice_start=0)
        except Exception as exc:  # 单条失败不拖垮整批
            outcome = {"verdict": "uncertain", "n_findings": 0, "secs": 0.0,
                       "error": f"{type(exc).__name__}: {exc}"}
        record = {
            "id": sid,
            "label": row.get("label", row.get("target")),
            "verdict": outcome["verdict"],
            "pred": eval_detection._to_binary(outcome["verdict"]),
            "cwe": row.get("cwe") or "",
            "source": row.get("source") or "",
            "n_findings": outcome["n_findings"],
            "secs": outcome["secs"],
        }
        if outcome["error"]:
            record["error"] = outcome["error"]
        records.append(record)
        print(f"[{index}/{len(rows)}] {sid} label={record['label']} "
              f"verdict={record['verdict']} findings={record['n_findings']} "
              f"({outcome['secs']}s)", flush=True)
    return records


def run_pairs(rows: List[Dict[str, Any]], *, limit: int = 0, sample_n: int = 0) -> List[Dict[str, Any]]:
    app = build_graph()
    if sample_n:
        rows = _stratify(rows, lambda r: r.get("cwe") or "", sample_n)
    elif limit:
        rows = rows[:limit]
    existing = _load_existing(PAIR_OUT, "pair_id")
    records: List[Dict[str, Any]] = []
    for index, row in enumerate(rows, start=1):
        case_id = str(row["case_id"])
        if case_id in existing:
            records.append(existing[case_id])
            continue
        slice_start = int((row.get("slice") or [1])[0])
        pair: Dict[str, Any] = {"pair_id": case_id, "cwe": row.get("cwe") or "", "vul": {}, "fixed": {}}
        for side, key in (("vul", "vul_file"), ("fixed", "fixed_file")):
            rel = str(row.get(key) or "")
            target = ROOT / rel if rel else None
            if target is None or not target.exists():
                pair[side] = {"verdict": "uncertain", "n_findings": 0, "missing": True}
                continue
            try:
                outcome = _run_file(app, target, case_id=f"{case_id}__{side}",
                                    repo=str(row.get("target") or ""), slice_start=slice_start)
            except Exception as exc:
                outcome = {"verdict": "uncertain", "n_findings": 0,
                           "error": f"{type(exc).__name__}: {exc}"}
            pair[side] = {"verdict": outcome["verdict"], "n_findings": outcome["n_findings"]}
            if outcome.get("error"):
                pair[side]["error"] = outcome["error"]
        records.append(pair)
        print(f"[{index}/{len(rows)}] {case_id} vul={pair['vul'].get('verdict')} "
              f"fixed={pair['fixed'].get('verdict')}", flush=True)
    return records


def _write_jsonl(path: Path, records: List[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n",
        encoding="utf-8",
    )


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--single", default=str(SINGLE_CASES))
    parser.add_argument("--pairs", default=str(PAIR_CASES))
    parser.add_argument("--limit", type=int, default=0, help="每集只跑前 N 条（顺序抽样调试）")
    parser.add_argument("--sample-n", type=int, default=0,
                        help="分层抽样：单标签按 label、成对按 CWE，各取前 N 条")
    parser.add_argument("--single-only", action="store_true")
    parser.add_argument("--pairs-only", action="store_true")
    parser.add_argument("--out-dir", default=str(EVAL_DIR))
    args = parser.parse_args(argv)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    samples: List[Dict[str, Any]] = []
    pairs: List[Dict[str, Any]] = []
    metrics: Dict[str, Any] = {}

    if not args.pairs_only:
        rows = _load_rows(Path(args.single))
        print(f"[single] {len(rows)} 条（limit={args.limit} sample_n={args.sample_n}）")
        samples = run_single(rows, limit=args.limit, sample_n=args.sample_n)
        _write_jsonl(out_dir / "single_label.jsonl", samples)
        metrics["classification"] = eval_detection.classification_metrics(
            [eval_detection.normalize_sample(r) for r in samples]
        )

    if not args.single_only:
        rows = _load_rows(Path(args.pairs))
        print(f"[pairs] {len(rows)} 条（limit={args.limit} sample_n={args.sample_n}）")
        pairs = run_pairs(rows, limit=args.limit, sample_n=args.sample_n)
        _write_jsonl(out_dir / "pairs.jsonl", pairs)
        metrics["pair"] = eval_detection.pair_accuracy(
            [eval_detection.normalize_pair(r) for r in pairs]
        )

    metrics_path = out_dir / "metrics.json"
    metrics_path.write_text(json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n=== 检测端指标 ===")
    if "classification" in metrics:
        c = metrics["classification"]
        print(f"n={c['n']} TP={c['tp']} FP={c['fp']} TN={c['tn']} FN={c['fn']}")
        print(f"Accuracy={c['accuracy']} Precision={c['precision']} "
              f"Recall={c['recall']} F1={c['f1']} FPR={c['fpr']}")
    if "pair" in metrics:
        p = metrics["pair"]
        print(f"pairs={p['pairs']} correct={p['correct']} PairAcc={p['pair_acc']}")
    print(f"written: {metrics_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
