#!/usr/bin/env python3
"""真实样例动态验证冒烟（不依赖 LLM，直接调 ``dynamic_check``）。

用途：在 WSL/Linux 工具链齐全的口径下，对评测集里的内存类真实样本跑一遍
动态编译 + Sanitizer 复现，统计 outcome 分布与降级原因，验证链路在真实代码上
可用。离线 / 缺工具链环境会整体降级为 uncertain，不抛错。

用法::

    .venv/bin/python tools/smoke_dynamic_real.py --limit 20
    .venv/bin/python tools/smoke_dynamic_real.py --set zeroday --limit 40
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

_DATA = ROOT / "other fix framework" / "datasets"

from tools.dynamic_check import (  # noqa: E402
    dynamic_check,
    _FUNC_RE,
    _FUNC_LOOSE_RE,
)

#: 控制流关键字，宽松正则误匹配时排除
_KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "do", "else"}


def first_function_name(code: str) -> str:
    m = _FUNC_RE.search(code) or _FUNC_LOOSE_RE.search(code)
    if not m:
        return ""
    name = m.group("name").split("::")[-1]
    return "" if name in _KEYWORDS else name


def list_vul_samples(dataset: str) -> list[Path]:
    if dataset == "zeroday":
        # 97 个子目录，各含 vul.c / nonvul.c；精确取 vul.c（nonvul 文件名也含 "vul"）
        return sorted(
            p.parent / "vul.c" for p in (_DATA / "zeroday_repair").glob("*/vul.c")
        )
    return sorted(
        p for p in (_DATA / "extractfix_dataset").glob("*.c") if "_vul" in p.name
    )


def cwe_of(path: Path) -> str:
    # CWE 号在父目录名（zeroday）或文件名（extractfix）上
    m = re.search(r"CWE-(\d+)", f"{path.parent.name}/{path.name}")
    return f"CWE-{m.group(1)}" if m else ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--set", choices=["extractfix", "zeroday"], default="extractfix")
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--json", action="store_true", help="输出每条明细 JSON")
    args = parser.parse_args(argv)

    samples = list_vul_samples(args.set)[: args.limit]
    outcomes: Counter[str] = Counter()
    verdicts: Counter[str] = Counter()
    rows: list[dict] = []

    for path in samples:
        code = path.read_text(encoding="utf-8", errors="replace")
        func = first_function_name(code)
        hypothesis = {
            "finding_id": path.stem,
            "cwe": cwe_of(path),
            "location": {"function": func},
        }
        result = dynamic_check(hypothesis, {"code": code})
        outcome = result.get("outcome", "?")
        verdict = result.get("verdict", "?")
        outcomes[outcome] += 1
        verdicts[verdict] += 1
        rows.append({
            "file": path.name,
            "function": func,
            "outcome": outcome,
            "verdict": verdict,
            "confidence": result.get("confidence"),
            "reason": result.get("reason", ""),
        })

    summary = {
        "dataset": args.set,
        "ran": len(rows),
        "outcomes": dict(outcomes),
        "verdicts": dict(verdicts),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    else:
        for r in rows:
            print(f"- {r['function'] or '(no func)'} | {r['outcome']} | {r['verdict']} | {r['reason'][:80]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
