"""angr 符号执行常驻 runner（子进程隔离，在 `.venv-py312` 解释器内运行）。

常驻模式：进程只启动一次、`import angr` 一次，后续每条 finding 经 stdin 行协议
复用同一进程；angr 首次加载约 13 秒（WSL 实测），单条探索仅 0.02–0.13 秒。

协议（每行一个 JSON 对象）：

* 请求::

    {"func_src": "...", "func_name": "check", "params": ["int x"],
     "sinks": ["..."], "timeout": 5}

* 响应::

    {"status": "reachable|unreachable|unknown", "reachable": bool,
     "sinks_hit": [...], "paths": [...], "conditions": [...], "reason": "..."}

本脚本不被主链路（Python 3.14）直接 import，由 `analysis_backends.AngrSymbolic`
经常驻子进程拉起；angr 缺失 / 编译失败 / 异常均降级为 `unknown`，不抛错到主进程。
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict


def _analyze(req: Dict[str, Any]) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "status": "unknown",
        "reachable": False,
        "sinks_hit": [],
        "paths": [],
        "conditions": [],
        "reason": "",
    }
    func_src = str(req.get("func_src") or "")
    func_name = str(req.get("func_name") or "")
    timeout = float(req.get("timeout") or 5)

    try:
        import angr  # type: ignore
    except Exception as exc:  # noqa: BLE001
        result["reason"] = f"angr 不可用: {type(exc).__name__}: {exc}"
        return result

    tmp = Path(tempfile.mkdtemp(prefix="angr_run_"))
    c_file = tmp / "t.c"
    exe = tmp / "t"
    # 占位 main 仅用于链接；angr 经 call_state 从目标函数入口起步，不执行 main。
    c_file.write_text(func_src + "\nint main(void){return 0;}\n", encoding="utf-8")

    try:
        subprocess.run(
            ["gcc", "-O0", "-g", str(c_file), "-o", str(exe)],
            check=True,
            timeout=timeout,
            capture_output=True,
        )
    except Exception as exc:  # noqa: BLE001
        result["reason"] = f"编译失败: {type(exc).__name__}"
        return result

    try:
        proj = angr.Project(str(exe), auto_load_libs=False)
        sym = proj.loader.find_symbol(func_name) if func_name else None
        if sym is None:
            result["reason"] = "未定位到目标函数符号"
            return result

        state = proj.factory.call_state(sym.rebased_addr)
        simgr = proj.factory.simulation_manager(state)
        # 可达性判据：存在一条返回非零的可行路径（sink 源码级对齐待后续细化）。
        simgr.explore(find=lambda s: s.solver.is_true(s.regs.rax != 0))
        found = simgr.found
        result["reachable"] = len(found) > 0
        result["status"] = "reachable" if found else "unreachable"
        result["reason"] = f"angr 探索：found={len(found)}"
    except Exception as exc:  # noqa: BLE001
        result["reason"] = f"符号探索异常: {type(exc).__name__}: {exc}"

    return result


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = _analyze(req)
        except Exception as exc:  # noqa: BLE001
            resp = {
                "status": "unknown",
                "reachable": False,
                "sinks_hit": [],
                "paths": [],
                "conditions": [],
                "reason": f"runner 异常: {type(exc).__name__}: {exc}",
            }
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
