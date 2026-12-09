"""修复端评测指标模块（对齐 KEARepair 口径）。

对标论文
--------
Cao 等，*Knowledge-Enhanced Agentic Vulnerability Repair*（arXiv:2607.00820）。

论文主指标 **Repair Rate = a/b × 100%**：

* 分子 ``a``：至少存在一个**可编译**、且**通过 PoC 安全测试**、并**通过功能测试**
  （单元测试套件）的补丁的漏洞数；
* 分母 ``b``：参评漏洞总数。

**分母契约**（与 :mod:`repair.intake` 一致）：``invalid_baseline`` / ``entry_skipped``
**不进分母**——它们的含义是"这条输入就不该拿去修"，不是"没修好"。

本模块只做**纯计算**，不跑模型、不编译、不写产物；除零安全（空集合返回 0.0）。

漏洞类型分组（论文六类 + 兜底 OTHER）
-----------------------------------
| 类型 | 含义 | 映射 CWE |
| --- | --- | --- |
| BO | 缓冲区溢出 / 越界读写 | 787, 120, 119, 125 |
| IO | 整数溢出 | 190, 682 |
| DZ | 除零 | 369 |
| UAF | 释放后使用 | 416 |
| NPD | 空指针解引用 | 476, 690 |
| IL | 无限循环 / 可达断言 | 835, 617 |
| OTHER | 未归入上述六类 | 其余（如 401 内存泄漏、457 未初始化变量） |
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from .schema import ENTRY_ACCEPTED, ENTRY_INVALID, ENTRY_SKIPPED

#: 不进 Repair Rate 分母的入口档位。
EXCLUDED_ENTRY_KINDS = (ENTRY_INVALID, ENTRY_SKIPPED)

#: CWE 编号 → 漏洞类型。
CWE_TO_TYPE: Dict[str, str] = {
    "787": "BO", "120": "BO", "119": "BO", "125": "BO",
    "190": "IO", "682": "IO",
    "369": "DZ",
    "416": "UAF",
    "476": "NPD", "690": "NPD",
    "835": "IL", "617": "IL",
}

#: 闭环判定中视为"通过"的档位。
PASS = "ok"

#: 记录里可能存放补丁尝试列表的键。
ATTEMPT_KEYS = ("attempts", "patches")


# --------------------------------------------------------------------------- #
# 字段提取（兼容完整 record 与扁平 outcome 两种形状）
# --------------------------------------------------------------------------- #

def _deep(record: Dict[str, Any], *path: str) -> Any:
    cur: Any = record
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def _cwe(record: Dict[str, Any]) -> str:
    cwe = _deep(record, "case", "vuln", "cwe")
    if not cwe:
        cwe = _deep(record, "vuln", "cwe")
    if not cwe:
        cwe = record.get("cwe")
    return str(cwe or "")


def _entry_kind(record: Dict[str, Any]) -> str:
    kind = _deep(record, "outcome", "entry_kind")
    if not kind:
        kind = _deep(record, "entry_kind")
    return str(kind or "")


def _final(record: Dict[str, Any]) -> str:
    final = _deep(record, "outcome", "final")
    if not final:
        final = _deep(record, "final")
    return str(final or "")


def _iters(record: Dict[str, Any]) -> int:
    iters = _deep(record, "outcome", "iters")
    if iters is None:
        iters = _deep(record, "iters")
    try:
        return int(iters) if iters is not None else 0
    except (TypeError, ValueError):
        return 0


def _secs(record: Dict[str, Any]) -> float:
    secs = _deep(record, "outcome", "secs")
    if secs is None:
        secs = _deep(record, "secs")
    try:
        return float(secs) if secs is not None else 0.0
    except (TypeError, ValueError):
        return 0.0


def _attempts(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    for key in ATTEMPT_KEYS:
        value = record.get(key)
        if isinstance(value, list):
            return [v for v in value if isinstance(v, dict)]
    return []


def vuln_type(cwe: str) -> str:
    """CWE 规范串（``CWE-125``）映射到漏洞类型；未收录返回 ``OTHER``。"""
    digits = str(cwe or "").upper().replace("CWE-", "").strip()
    return CWE_TO_TYPE.get(digits, "OTHER")


# --------------------------------------------------------------------------- #
# 成功判据
# --------------------------------------------------------------------------- #

def attempt_passes(attempt: Dict[str, Any]) -> bool:
    """单轮补丁是否通过闭环：可编译 + PoC 安全测试 + 功能测试全 ok。"""
    return (
        str(attempt.get("compile") or "") == PASS
        and str(attempt.get("poc") or "") == PASS
        and str(attempt.get("test") or "") == PASS
    )


def is_repaired(record: Dict[str, Any]) -> bool:
    """该 case 是否修复成功。

    优先级：

    1. 已接补丁闭环（记录带 ``attempts``/``patches``）：任一轮三关全过即成功；
    2. 否则回退到终局判定：``outcome.final == "success"``。

    注：当前 R1 检索阶段尚未生成补丁，终局只会到 ``retrieved``/``no_match``，
    成功判据随闭环落地后由 attempts 接管。
    """
    attempts = _attempts(record)
    if attempts:
        return any(attempt_passes(a) for a in attempts)
    return _final(record) == "success"


# --------------------------------------------------------------------------- #
# 汇总
# --------------------------------------------------------------------------- #

def _rate(repaired: int, denominator: int) -> float:
    return round(100 * repaired / denominator, 2) if denominator else 0.0


def _bucket(den: int, repaired: int) -> Dict[str, Any]:
    return {"denominator": den, "repaired": repaired, "repair_rate": _rate(repaired, den)}


def evaluate_repair(records: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """汇总 Repair Rate、分类型 / 分 CWE 修复率、平均迭代与耗时。

    返回结构：

    * ``total``：全部记录数；
    * ``excluded``：被挡在分母外的计数（按入口档位）；
    * ``denominator``：进 Repair Rate 分母的 accepted case 数；
    * ``repaired``：分子（修复成功数）；
    * ``repair_rate``：总体修复率（百分比）；
    * ``by_type`` / ``by_cwe``：分组修复率；
    * ``avg_iters`` / ``avg_secs``：accepted case 的平均迭代轮数 / 耗时；
    * ``final_distribution``：终局分布（供复盘失败模式）。
    """
    records = list(records)
    total = len(records)

    excluded: Dict[str, int] = {}
    denominator = 0
    repaired = 0
    iters_sum = 0
    secs_sum = 0.0
    final_distribution: Dict[str, int] = {}

    by_type: Dict[str, Dict[str, int]] = {}
    by_cwe: Dict[str, Dict[str, int]] = {}

    for record in records:
        kind = _entry_kind(record)
        final = _final(record)
        final_distribution[final] = final_distribution.get(final, 0) + 1

        if kind in EXCLUDED_ENTRY_KINDS:
            excluded[kind] = excluded.get(kind, 0) + 1
            continue

        # 入口未标档位时，按 accepted 计入（评测集索引默认 verdict=accept）。
        denominator += 1
        iters_sum += _iters(record)
        secs_sum += _secs(record)

        cwe = _cwe(record)
        bucket_type = vuln_type(cwe)
        type_slot = by_type.setdefault(bucket_type, {"denominator": 0, "repaired": 0})
        cwe_slot = by_cwe.setdefault(cwe or "?", {"denominator": 0, "repaired": 0})

        if is_repaired(record):
            repaired += 1
            type_slot["repaired"] += 1
            cwe_slot["repaired"] += 1
        type_slot["denominator"] += 1
        cwe_slot["denominator"] += 1

    return {
        "total": total,
        "excluded": excluded,
        "denominator": denominator,
        "repaired": repaired,
        "repair_rate": _rate(repaired, denominator),
        "by_type": {t: _bucket(s["denominator"], s["repaired"]) for t, s in sorted(by_type.items())},
        "by_cwe": {c: _bucket(s["denominator"], s["repaired"]) for c, s in sorted(by_cwe.items())},
        "avg_iters": round(iters_sum / denominator, 2) if denominator else 0.0,
        "avg_secs": round(secs_sum / denominator, 3) if denominator else 0.0,
        "final_distribution": dict(sorted(final_distribution.items())),
    }


def render_summary(result: Dict[str, Any]) -> str:
    """把汇总结果渲染成可读 Markdown（报告/复盘直接取这里）。"""
    lines: List[str] = [
        "# 修复端评测汇总",
        "",
        f"- 总记录数：{result['total']}",
        f"- 进分母（accepted）：{result['denominator']}",
        f"- 排除（不计入失败）：{result['excluded']}",
        f"- 修复成功：{result['repaired']}",
        f"- **Repair Rate：{result['repair_rate']}%**",
        f"- 平均迭代轮数：{result['avg_iters']} ｜ 平均耗时：{result['avg_secs']}s",
        "",
        "## 分类型修复率",
        "",
        "| 类型 | 修复/参评 | Repair Rate |",
        "| --- | ---: | ---: |",
    ]
    for t, slot in result["by_type"].items():
        lines.append(f"| {t} | {slot['repaired']}/{slot['denominator']} | {slot['repair_rate']}% |")
    lines += ["", "## 分 CWE 修复率", "", "| CWE | 修复/参评 | Repair Rate |", "| --- | ---: | ---: |"]
    for c, slot in result["by_cwe"].items():
        lines.append(f"| {c} | {slot['repaired']}/{slot['denominator']} | {slot['repair_rate']}% |")
    lines += ["", "## 终局分布", "", "| final | 数量 |", "| --- | ---: |"]
    for final, count in result["final_distribution"].items():
        lines.append(f"| {final or '—'} | {count} |")
    return "\n".join(lines)


__all__ = [
    "EXCLUDED_ENTRY_KINDS",
    "CWE_TO_TYPE",
    "vuln_type",
    "attempt_passes",
    "is_repaired",
    "evaluate_repair",
    "render_summary",
]
