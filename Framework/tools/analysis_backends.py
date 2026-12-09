"""符号执行 / 动态污点跟踪（DTaint）后端抽象接口。

符号执行后端已接入 angr（子进程隔离到独立 Python 3.12 venv，常驻 runner 复用）；
污点跟踪后端仍为预留抽象接口。后端运行环境不可用（缺解释器 / 缺 runner）时，
工厂统一返回 :class:`_UnavailableBackend`，结果状态为 ``unavailable``，不产出
任何有罪/无罪结论。

与现有模块的分工：

* ``verify_taint`` —— 静态调用图 + 守卫作用域核验（不执行）；
* ``dynamic_check`` —— 编译运行 + Sanitizer 崩溃监控（动态执行）；
* 符号执行 / DTaint（本模块）—— 路径约束求解 / 污点传播追踪，
  用于补静态可达性判断与动态样本覆盖不到的路径。

## 插拔后端

实现对应抽象类 → 调用 :func:`register_backend` 注册 → 工厂取用：

.. code-block:: python

    register_backend("symbolic", "angr", AngrSymbolic)
    backend = get_symbolic_backend("angr")

后端未注册或环境不可用时，工厂一律返回 :class:`_UnavailableBackend`，结果状态
``unavailable``。
"""
from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional

#: 仓库根（tools/ 的上一级）与 angr runner 脚本路径。
_ROOT = Path(__file__).resolve().parent.parent
_RUNNER = Path(__file__).resolve().parent / "_angr_runner.py"
#: 单条分析超时秒数（含常驻进程首次 import angr 的加载时间；探索本身约 0.1 秒）。
_ANGR_TIMEOUT = 30.0

#: 分析结果状态：
#: * ``reachable``   —— 后端确认源到汇可达（有罪方向）；
#: * ``unreachable`` —— 后端确认不可达；
#: * ``unknown``    —— 后端跑完但证据不足；
#: * ``unavailable`` —— 后端未配置 / 未接入，未做分析。
ResultStatus = str

AnalysisResult = Dict[str, Any]


def _unavailable(kind: str, backend: str = "unavailable") -> AnalysisResult:
    return {
        "status": "unavailable",
        "backend": backend,
        "kind": kind,
        "findings": [],
        "evidence": {"reason": f"{kind} 后端未接入，未执行分析"},
    }


class SymbolicAnalyzer(ABC):
    """符号执行后端抽象：在约束求解下判断源到汇是否存在可达路径。"""

    name: str = "symbolic"

    @abstractmethod
    def analyze(
        self,
        func_src: str,
        params: List[str],
        sinks: List[str],
        context: Dict[str, Any],
    ) -> AnalysisResult:
        """对单个函数做符号执行分析。"""


class TaintTracker(ABC):
    """动态污点跟踪后端抽象：追踪污点从源到汇的传播。"""

    name: str = "taint"

    @abstractmethod
    def track(
        self,
        func_src: str,
        sources: List[str],
        sinks: List[str],
        context: Dict[str, Any],
    ) -> AnalysisResult:
        """对单个函数做污点传播追踪。"""


class _UnavailableBackend:
    """占位后端：未接入真实引擎时返回 unavailable，不冒充分析结果。"""

    name = "unavailable"

    def analyze(self, *_args: Any, **_kwargs: Any) -> AnalysisResult:
        return _unavailable("symbolic", self.name)

    def track(self, *_args: Any, **_kwargs: Any) -> AnalysisResult:
        return _unavailable("taint", self.name)


def _resolve_python() -> Optional[str]:
    """定位 3.12 隔离 venv 解释器；缺失返回 None（主链路 3.14 不 import angr）。"""
    bin_dir = _ROOT / ".venv-py312" / "bin"
    cand = bin_dir / ("python.exe" if os.name == "nt" else "python")
    return str(cand) if cand.exists() else None


class AngrSymbolic(SymbolicAnalyzer):
    """angr 符号执行后端（子进程隔离，常驻进程复用）。

    主进程不 import angr：拉起一个常驻的 `.venv-py312` runner 子进程，经 stdin/stdout
    行协议复用；angr 只在子进程内加载一次（首次约 13 秒，单条探索约 0.1 秒）。
    缺解释器 / 缺 runner / 超时 / 进程损坏一律降级 `unavailable`，不阻断 A/B/C 主流程。
    """

    name = "angr"
    _shared_proc: Optional[subprocess.Popen] = None
    _lock = threading.Lock()

    def __init__(
        self,
        python: Optional[str] = None,
        runner: Optional[Path] = None,
        timeout: float = _ANGR_TIMEOUT,
    ) -> None:
        self._python = python if python is not None else _resolve_python()
        self._runner = runner or _RUNNER
        self._timeout = timeout

    def available(self) -> bool:
        """运行环境是否可用：3.12 解释器与 runner 脚本均存在；否则工厂回退占位。"""
        return bool(self._python) and self._runner.exists()

    def _spawn(self) -> subprocess.Popen:
        if not self._python:
            raise RuntimeError("3.12 隔离解释器缺失")
        return subprocess.Popen(
            [self._python, str(self._runner)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )

    def _ensure(self) -> None:
        proc = type(self)._shared_proc
        if proc is not None and proc.poll() is None:
            return
        type(self)._shared_proc = self._spawn()

    def _kill(self) -> None:
        proc = type(self)._shared_proc
        if proc is not None:
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass
        type(self)._shared_proc = None

    def _request(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._ensure()
            proc = type(self)._shared_proc
            proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
            proc.stdin.flush()
            q: "queue.Queue[str]" = queue.Queue()

            def _read() -> None:
                q.put(proc.stdout.readline())

            t = threading.Thread(target=_read, daemon=True)
            t.start()
            t.join(self._timeout)
            if t.is_alive():
                self._kill()
                raise TimeoutError("angr runner 响应超时")
            line = q.get_nowait()
            if not line:
                self._kill()
                raise RuntimeError("angr runner 无响应（进程退出）")
            return json.loads(line)

    def analyze(
        self,
        func_src: str,
        params: List[str],
        sinks: List[str],
        context: Dict[str, Any],
    ) -> AnalysisResult:
        base = _unavailable("symbolic", self.name)
        if not self._python:
            base["evidence"]["reason"] = "3.12 隔离解释器缺失，angr 后端降级 unavailable"
            return base
        if not self._runner.exists():
            base["evidence"]["reason"] = "angr runner 脚本缺失"
            return base

        payload = {
            "func_src": func_src,
            "func_name": str((context or {}).get("func_name") or ""),
            "params": params or [],
            "sinks": sinks or [],
            "timeout": self._timeout,
        }
        try:
            out = self._request(payload)
        except Exception as exc:  # noqa: BLE001
            self._kill()
            base["evidence"]["reason"] = f"子进程异常: {type(exc).__name__}: {exc}"
            return base

        status = str(out.get("status") or "unknown")
        if status not in ("reachable", "unreachable", "unknown"):
            status = "unknown"
        return {
            "status": status,
            "backend": self.name,
            "kind": "symbolic",
            "findings": [],
            "evidence": out,
        }


#: 后端注册表：``kind -> {name -> backend_cls}``；angr 后端已注册，其余后端仍为空。
_REGISTRY: Dict[str, Dict[str, type]] = {"symbolic": {"angr": AngrSymbolic}, "taint": {}}


def register_backend(kind: str, name: str, backend_cls: type) -> None:
    """注册一个后端实现（``kind`` 为 ``symbolic`` 或 ``taint``）。"""
    if kind not in _REGISTRY:
        raise ValueError(f"未知后端类型: {kind}")
    _REGISTRY[kind][name] = backend_cls


def _get(kind: str, name: Optional[str]) -> Any:
    pool = _REGISTRY.get(kind, {})
    if not pool:
        return _UnavailableBackend()
    if name is None:
        cls = next(iter(pool.values()))
    else:
        cls = pool.get(name)
    if cls is None:
        return _UnavailableBackend()
    backend = cls()
    # 后端运行环境不可用（缺解释器 / 缺 runner）时回退占位，不冒充真实分析。
    if hasattr(backend, "available") and not backend.available():
        return _UnavailableBackend()
    return backend


def get_symbolic_backend(name: Optional[str] = None) -> SymbolicAnalyzer:
    """取符号执行后端；未接入时返回占位后端（结果状态 unavailable）。"""
    return _get("symbolic", name)


def get_taint_backend(name: Optional[str] = None) -> TaintTracker:
    """取污点跟踪后端；未接入时返回占位后端（结果状态 unavailable）。"""
    return _get("taint", name)
