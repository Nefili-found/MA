"""第三路符号执行后端离线测试：降级、映射口径、补强规则。

不调模型、不编译、不拉起 angr 子进程；后端结果经 fake 后端注入。
"""
from __future__ import annotations

import pytest

from tools import analysis_backends
from tools.symbolic_check import (
    CONF_SYMBOLIC_REACHABLE,
    CONF_SYMBOLIC_UNREACHABLE,
    symbolic_check,
)
import verify_agent.signals as signals


def _hyp() -> dict:
    return {
        "finding_id": "x",
        "taint_sink": "memcpy",
        "location": {"function": "copy_name"},
    }


def _ctx() -> dict:
    return {"code": "int copy_name(void){return 0;}", "file": "x.c", "line_range": [1, 3]}


class _FakeBackend:
    def __init__(self, result: dict) -> None:
        self._result = result

    def analyze(self, func_src, params, sinks, context):
        return self._result


def _patch_backend(monkeypatch, result: dict) -> None:
    monkeypatch.setattr(
        analysis_backends, "get_symbolic_backend", lambda name: _FakeBackend(result)
    )


def test_mapping_reachable(monkeypatch):
    _patch_backend(monkeypatch, {
        "status": "reachable", "backend": "angr", "kind": "symbolic",
        "findings": [], "evidence": {"reason": "found=1"},
    })
    out = symbolic_check(_hyp(), _ctx())
    assert out["verdict"] == "accept"
    assert out["confidence"] == CONF_SYMBOLIC_REACHABLE
    assert out["evidence"]["path_status"] == "reachable"
    assert out["evidence"]["symbolic"]["reason"] == "found=1"


def test_mapping_unreachable_challenge_not_reject(monkeypatch):
    # 不可达封顶 0.70、challenge，永不 reject。
    _patch_backend(monkeypatch, {
        "status": "unreachable", "backend": "angr", "kind": "symbolic",
        "findings": [], "evidence": {"reason": "no path"},
    })
    out = symbolic_check(_hyp(), _ctx())
    assert out["verdict"] == "challenge"
    assert out["confidence"] == CONF_SYMBOLIC_UNREACHABLE
    assert out["verdict"] != "reject"


def test_mapping_unknown_uncertain(monkeypatch):
    _patch_backend(monkeypatch, {
        "status": "unknown", "backend": "angr", "kind": "symbolic",
        "findings": [], "evidence": {"reason": "compile_failed"},
    })
    out = symbolic_check(_hyp(), _ctx())
    assert out["verdict"] == "uncertain"
    assert out["confidence"] == 0.0


def test_unavailable_degrades_uncertain(monkeypatch):
    _patch_backend(monkeypatch, {
        "status": "unavailable", "backend": "unavailable", "kind": "symbolic",
        "findings": [], "evidence": {"reason": "3.12 解释器缺失"},
    })
    out = symbolic_check(_hyp(), _ctx())
    assert out["verdict"] == "uncertain"
    assert out["confidence"] == 0.0


def test_supplement_does_not_flip_verdict(monkeypatch):
    """第三路 accept 只提置信度，不把 uncertain 翻成 accept（补强证据不单方推翻）。"""
    calls: list[str] = []

    def fake_execute(execution, name, fn, hypothesis, context, **kwargs):
        calls.append(name)
        if name == "verify_taint":
            return {"verdict": "uncertain", "confidence": 0.0,
                    "reason": "静态不确定", "evidence": {}}
        if name == "symbolic":
            return {"verdict": "accept", "confidence": CONF_SYMBOLIC_REACHABLE,
                    "reason": "符号可达", "evidence": {"symbolic": {"reason": "found=1"}}}
        return {"verdict": "uncertain", "confidence": 0.0, "reason": "", "evidence": {}}

    monkeypatch.setattr(signals, "execute", fake_execute)
    out = signals.tool_signal(
        _hyp(), _ctx(),
        symbolic_enabled=True,
    )
    assert "symbolic" in calls
    # verdict 保持 uncertain，不被第三路翻成 accept
    assert out["verdict"] == "uncertain"
    # 置信度被补强提到 0.85
    assert out["confidence"] == CONF_SYMBOLIC_REACHABLE
    assert "symbolic" in out["evidence"]


def test_symbolic_disabled_not_called(monkeypatch):
    calls: list[str] = []

    def fake_execute(execution, name, fn, hypothesis, context, **kwargs):
        calls.append(name)
        return {"verdict": "uncertain", "confidence": 0.0,
                "reason": "", "evidence": {}}

    monkeypatch.setattr(signals, "execute", fake_execute)
    signals.tool_signal(_hyp(), _ctx(), symbolic_enabled=False)
    assert "symbolic" not in calls
