"""第三路符号执行核验工具（工具信号实现）。

口径对齐 `DESIGN_symbolic_taint.md` §6.1：

* 符号 `reachable`（求解确认源到汇存在可行路径）→ ``accept`` **0.85**，补强证据；
* 符号 `unreachable`（证不可达）→ ``challenge`` 封顶 **0.70**，**永不 reject**；
* `unknown` / `unavailable` → ``uncertain`` 0.0，不产结论。

第三路是补强证据，**不具备单方 overturn 资格**：不能单方推翻有罪结论，也不单方把
``uncertain`` 翻成 ``accept``；同向并入时置信度取 `max`。
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from tools import analysis_backends
from tools.verify_taint import VERDICT_TO_STATUS

TOOL_NAME = "symbolic_check"

#: 符号可达：有约束求解支撑，但未观察到运行时崩溃、环境建模不完整，不作硬证据。
CONF_SYMBOLIC_REACHABLE = 0.85
#: 符号不可达：建模缺失会漏路径，封顶低于 τ=0.8，仅作弱化提示，永不 reject。
CONF_SYMBOLIC_UNREACHABLE = 0.70


def _func_name(hypothesis: Dict[str, Any]) -> str:
    loc = hypothesis.get("location") or {}
    raw = str(loc.get("function") or hypothesis.get("taint_sink") or "")
    return raw.split("::")[-1].strip()


def symbolic_check(
    hypothesis: Dict[str, Any],
    context: Dict[str, Any],
    enabled: Optional[bool] = None,
) -> Dict[str, Any]:
    """对单个假设跑 angr 符号执行核验，返回与 ``verify_taint`` 同构的工具信号结构。

    :param enabled: 应用层开关；显式 ``False`` 直接跳过，不拉起 angr 子进程。
    """
    context = context or {}
    if enabled is False:
        return {
            "status": "uncertain",
            "verdict": "uncertain",
            "confidence": 0.0,
            "reason": "符号执行已关闭（verify.symbolic.enabled=false）",
            "evidence": {"skipped": True},
            "tool_name": TOOL_NAME,
            "raw_output": {},
        }
    code = str(context.get("code") or "")

    sinks: List[str] = []
    for key in ("taint_sink",):
        val = hypothesis.get(key)
        if val:
            sinks.append(str(val))

    backend = analysis_backends.get_symbolic_backend("angr")
    result = backend.analyze(
        code, [], sinks, {"func_name": _func_name(hypothesis)}
    )
    status = str(result.get("status") or "unknown")
    evidence: Dict[str, Any] = result.get("evidence") or {}

    if status == "reachable":
        verdict, conf, reason = (
            "accept",
            CONF_SYMBOLIC_REACHABLE,
            "符号执行确认源到汇存在可行路径",
        )
    elif status == "unreachable":
        verdict, conf, reason = (
            "challenge",
            CONF_SYMBOLIC_UNREACHABLE,
            "符号执行证不可达（建模缺失可能漏路径，仅弱化提示，不 reject）",
        )
    else:
        verdict, conf, reason = (
            "uncertain",
            0.0,
            f"符号执行未给出结论: {evidence.get('reason') or status}",
        )

    return {
        "status": VERDICT_TO_STATUS.get(verdict, "uncertain"),
        "verdict": verdict,
        "confidence": conf,
        "reason": reason,
        "evidence": {
            "path": [],
            "path_status": status,
            "conditions": [],
            "blockers": [],
            "used_tools": ["angr_symbolic"],
            "symbolic": evidence,
        },
        "tool_name": TOOL_NAME,
        "raw_output": {"backend": result.get("backend"), "status": status},
    }
