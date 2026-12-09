# -*- coding: utf-8 -*-
"""dynamic_check 冒烟测试：本机无 gcc，只验证降级路径与 harness 生成逻辑。"""
import json
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import tools.dynamic_check as dc
from tools.dynamic_check import (
    CONF_DYNAMIC_CRASH,
    MAX_ITERATIONS,
    NEIGHBOR_TOP_K,
    OUTCOME_DISABLED,
    OUTCOME_NOT_APPLICABLE,
    OUTCOME_CRASH,
    OUTCOME_SAFE,
    OUTCOME_TOOLCHAIN_MISSING,
    dynamic_check,
    _extract_function,
    _gen_calls,
    _collect_dep_sources,
    _extract_type_definitions,
    _param_role,
    _split_params,
    _harness,
    _minimize_call,
    _parse_gcov_lines,
    _read_line_coverage,
    _export_gcov,
    _coverage_signature,
    _rank_by_coverage,
    _neighbor_mutate,
    _is_crash,
    _is_memory_cwe,
    _attribute_crash,
    _ATTRIBUTIONS_ACCEPTABLE,
    _parse_llm_seeds,
    _merge_seeds,
    _llm_seeds,
    _FUNC_RE,
    _FUNC_LOOSE_RE,
    _NUMERIC_RE,
    _STRING_LITERAL_RE,
    _sanitizer_flags,
    _toolchain,
    _classify_compile_error,
    _param_ptr_type,
    _is_void_return,
    _crash_mark,
)

def _exec_available() -> bool:
    """是否具备"真正复现崩溃"的条件：docker 容器，或本地编译器可链接 sanitizer。

    仅存在 gcc 但工具链未带 ASan/UBSan 运行库（部分 MinGW 构建）时，小范围
    栈/堆越界不触发 SEGV，正向崩溃用例继续 SKIP，不在此环境断言 accept。
    """
    if shutil.which("docker") is not None:
        return True
    compiler = _toolchain()
    return compiler is not None and bool(_sanitizer_flags(compiler, False))


SAMPLE_VULN = """
#include <string.h>
void copy_name(char *dst, const char *src, int len) {
    memcpy(dst, src, len);
}
"""

# 1) 语法：动态导入无报错
print("[1] import OK")

# 2) 内存类 CWE：无执行环境时优雅跳过（uncertain/0.0）；有可链接 sanitizer 的
#    编译器或 docker 时，越界样本会被真实复现 → accept/0.92。两种环境都不抛错、不 reject。
h = {
    "finding_id": "f-001",
    "cwe": "CWE-119",
    "location": {"function": "copy_name"},
}
r = dynamic_check(h, {"code": SAMPLE_VULN})
print("[2] memory CWE result:", r["verdict"], "| conf:", r["confidence"], "|", r["reason"])
if _exec_available():
    assert r["verdict"] == "accept" and r["confidence"] == CONF_DYNAMIC_CRASH
else:
    assert r["verdict"] == "uncertain" and r["confidence"] == 0.0

# 3) 非内存类 CWE → 直接跳过（不会尝试编译）
h2 = {"finding_id": "f-002", "cwe": "CWE-78", "location": {"function": "copy_name"}}
r2 = dynamic_check(h2, {"code": SAMPLE_VULN})
print("[3] non-memory CWE result:", r2["reason"])
assert "非内存类" in r2["reason"]

# 4) harness 生成逻辑：提取函数 + 生成变异调用（不编译，只打印）
func_src = _extract_function(SAMPLE_VULN, "copy_name")
m = _FUNC_RE.search(func_src)
calls = _gen_calls("copy_name", [p.strip() for p in m.group("params").split(",")])
print("[4] extracted func:", "copy_name" in func_src, "| calls generated:", len(calls))
print("    sample call:", calls[0])

# 5) 永不 reject 检查：异常输入（空 code、无函数名）也返回 uncertain
r3 = dynamic_check({"finding_id": "f-003", "cwe": "CWE-120"}, {"code": ""})
print("[5] empty code result:", r3["verdict"], "|", r3["reason"])
assert r3["verdict"] != "reject"


# 6) 应用层开关 enabled=False → 直接跳过，不探测工具链、不触发编译/运行
h_off = {"finding_id": "f-004", "cwe": "CWE-119", "location": {"function": "copy_name"}}
r_off = dynamic_check(h_off, {"code": SAMPLE_VULN}, enabled=False)
print("[6] disabled:", r_off["verdict"], "|", r_off["reason"])
assert r_off["verdict"] == "uncertain" and r_off["confidence"] == 0.0
assert "已关闭" in r_off["reason"]

# 7) 正向崩溃复现：有 docker 或本地编译器可链接 sanitizer 时，越界样本应被
#    ASan/运行时错误抓住 → accept 0.92；缺执行环境 / 缺 sanitizer 运行库时跳过。
if not _exec_available():
    print("[7] SKIP: 未找到可链接 ASan/UBSan 的编译器或 docker，正向崩溃用例不在本机执行")
else:
    r_crash = dynamic_check(
        {"finding_id": "f-005", "cwe": "CWE-120",
         "location": {"function": "copy_name"}},
        {"code": SAMPLE_VULN},
    )
    print("[7] crash reproduce:", r_crash["verdict"],
          "| conf:", r_crash["confidence"], "|", r_crash["reason"])
    assert r_crash["verdict"] == "accept"
    assert r_crash["confidence"] == CONF_DYNAMIC_CRASH
    assert r_crash["evidence"].get("crash") is True

# ---- P1：harness 依赖补齐 + 种子增强（本机只验证生成逻辑，不编译） ----

SAMPLE_WITH_DEPS = """
#include <string.h>
struct name_buf { char data[32]; };
static int clamp_len(int n) { return n > 256 ? 256 : n; }
void copy_name(char *dst, const char *src, int len) {
    int safe = clamp_len(len);
    memcpy(dst, src, safe);
}
"""

# 8) 依赖闭包：同文件 helper 被收集进 harness 依赖列表
func_src_dep = _extract_function(SAMPLE_WITH_DEPS, "copy_name")
dep_names, dep_srcs, dep_source = _collect_dep_sources(
    SAMPLE_WITH_DEPS, "copy_name", func_src_dep
)
print("[8] dep functions:", dep_names, "| source:", dep_source)
assert "clamp_len" in dep_names
assert any("clamp_len" in s for s in dep_srcs)

# 9) 类型定义：struct 定义被提取进 harness 头部
type_defs = _extract_type_definitions(SAMPLE_WITH_DEPS)
print("[9] type defs:", [d.split()[1] if len(d.split()) > 1 else d for d in type_defs])
assert any("struct name_buf" in d for d in type_defs)

# 10) 种子增强：参数角色推断 + 串字面量 + 越界联动 + 上限截断
assert _param_role("char *dst") == "buffer"
assert _param_role("const char *src") == "buffer"
assert _param_role("int len") == "length"
calls2 = _gen_calls("copy_name", ["char *dst", "const char *src", "int len"])
print("[10] enhanced seeds:", len(calls2), "| sample:", calls2[0])
assert any('"A"' in c for c in calls2), "应包含短串字面量种子"
assert any("malloc(1)" in c and "4096" in c for c in calls2), "应包含小缓冲+大长度越界联动"
assert len(calls2) <= MAX_ITERATIONS

# 11) harness 拼装：类型定义 + 依赖函数 + 被测函数 + 分种子 main 同处一个编译单元
harness_text = _harness(type_defs, dep_srcs, func_src_dep, calls2)
assert "struct name_buf" in harness_text
assert "clamp_len" in harness_text
assert "int main(int argc" in harness_text
assert "atoi(argv[1])" in harness_text
print("[11] harness assembled: type defs + deps + target + indexed main")

# 12) 种子索引定位：每个种子包成独立 seed_i，main 的 case 与之一一对应
for i, call in enumerate(calls2):
    assert f"static void seed_{i}(void) {{ {call} }}" in harness_text, f"seed_{i} 与调用不匹配"
    assert f"case {i}: seed_{i}();" in harness_text, f"case {i} 缺失"
print("[12] seed index mapping: %d seeds → seed_i + case i" % len(calls2))

# ---- A 档：结果分级 / 种子边界 / harness 防护片段（离线只验生成与降级） ----

# 13) 结果分级：顶层 outcome 与证据 outcome 一致，分级口径与开关/适用域对应
assert r_off["outcome"] == OUTCOME_DISABLED, r_off["outcome"]
assert r_off["evidence"]["outcome"] == OUTCOME_DISABLED
assert r2["outcome"] == OUTCOME_NOT_APPLICABLE, r2["outcome"]
# 无编译器/docker → toolchain_missing；有编译器跑通未崩 → safe；有环境且被
# ASan/运行时错误抓住 → crash。三种环境都绝不 reject。
assert r["outcome"] in (OUTCOME_TOOLCHAIN_MISSING, OUTCOME_SAFE, OUTCOME_CRASH), r["outcome"]
assert r["evidence"]["outcome"] == r["outcome"]
# 未崩 / 降级结果绝不 reject，且带超时计数档（离线无超时，记 0）
assert r["evidence"].get("timeouts") == 0
print("[13] outcome labels:", r_off["outcome"], "/", r2["outcome"], "/", r["outcome"])

# 14) 种子边界：整数含 INT_MIN 极值；buffer 种子含随机字母串与转义串
assert any("-2147483648" in c for c in calls2), "应含 INT_MIN 边界整数种子"
assert any("\\n\\t" in c for c in calls2), "应含特殊转义串种子"
assert any('"' in c and any(ch.isalnum() for ch in c) for c in calls2)
print("[14] boundary seeds: INT_MIN + escape literal + random alnum literal present")

# 15) harness 防护片段：CPU 时间 / 可写文件上限与危险信号保持默认处置（Linux 下生效）
assert "_apply_limits" in harness_text
assert "setrlimit" in harness_text
assert "RLIMIT_CPU" in harness_text and "RLIMIT_FSIZE" in harness_text
assert "#ifdef __linux__" in harness_text
# 不再设 RLIMIT_AS / RLIMIT_STACK：64 位 ASan 影子内存与栈 guard 段与严格 rlimit 不兼容
assert "setrlimit(RLIMIT_AS" not in harness_text
assert "setrlimit(RLIMIT_STACK" not in harness_text
print("[15] harness guard: rlimit(CPU/FSIZE) + signal defaults present (AS/STACK 不限)")

# ---- 步骤 2/3：最小化二分与覆盖率行级解析（离线用样例文本/回调验证） ----

# 16) 数值收缩：大整数被替换为仍复现崩溃的最简候选；replay=None 原样返回
call_num = 'copy_name((char*)malloc(64), "longstringAAAA", 4096);'


def _replay_num(trial: str) -> bool:
    # 模拟：去掉 4096 这个危险大长度后崩溃仍复现
    return "4096" not in trial


min_num, rec_num = _minimize_call(call_num, replay=_replay_num)
print("[16] minimized num:", min_num, "| steps:", rec_num["steps"])
assert "4096" not in min_num
assert rec_num["minimized"] is True
min_raw, rec_raw = _minimize_call(call_num, replay=None)
assert min_raw == call_num and rec_raw["minimized"] is False

# 17) 串二分：前缀仍崩则继续砍；前缀不崩即保守停止，记录截断步
call_str = 'copy_name("longstringAAAA", 1);'


def _replay_str(trial: str) -> bool:
    m = _STRING_LITERAL_RE.search(trial)
    return m is not None and len(m.group(1)) <= 7


min_str, rec_str = _minimize_call(call_str, replay=_replay_str)
m_str = _STRING_LITERAL_RE.search(min_str)
print("[17] minimized str:", m_str.group(1), "| steps:", rec_str["steps"])
assert len(m_str.group(1)) <= 14  # 不超过原始长度
assert rec_str["minimized"] is True

# 18) gcov 文本解析：正计数行计入覆盖，不可执行/未覆盖行不计入
GCOV_SAMPLE = """
        -:    0:Source:copy.c
        2:    1:#include <string.h>
        5:    2:void copy_name(char *dst, const char *src, int len) {
    #####:    3:    memcpy(dst, src, len);
        1:    4:}
"""
covered = _parse_gcov_lines(GCOV_SAMPLE)
print("[18] gcov covered lines:", sorted(covered))
assert covered == {1, 2, 4}

# 19) _read_line_coverage：有 .gcov 文本返回行号集合；空目录返回 None
with tempfile.TemporaryDirectory() as td:
    cov = _read_line_coverage(td)
    assert cov is None, "无 .gcov 文本应返回 None"
    with open(Path(td) / "harness.gcov", "w", encoding="utf-8") as fh:
        fh.write(GCOV_SAMPLE)
    cov2 = _read_line_coverage(td)
    assert cov2 == {1, 2, 4}
print("[19] line coverage readback:", sorted(cov2))

# 20) 第二轮闭环·导出降级：空目录无 gcov 产物时导出不抛异常，签名回退 None
with tempfile.TemporaryDirectory() as td:
    _export_gcov(td, None, False)
    assert _coverage_signature(td) is None, "空目录无覆盖产物应返回 None"
print("[20] gcov export degrades silently; empty dir signature -> None")

# 21) 第二轮闭环·覆盖增量排序：新增覆盖多的种子排前（临时开启覆盖反馈）
old_cov = dc.COVERAGE_ENABLED
dc.COVERAGE_ENABLED = True
try:
    calls_rank = ["seed_a", "seed_b"]
    sigs = {0: frozenset({1}), 1: frozenset({1, 2, 3, 4})}
    ordered, gains = _rank_by_coverage(calls_rank, sigs)
    assert ordered[0] == "seed_b", f"增量更大的 seed_b 应排前: {ordered}"
    assert gains[1][0] > gains[0][0], "seed_b 新增覆盖量应大于 seed_a"
finally:
    dc.COVERAGE_ENABLED = old_cov
print("[21] coverage-gain ranking: higher-gain seed first")

# 22) 第二轮闭环·邻域变异候选去重：候选不含首轮原调用，且与首轮集合不相交
sample_call = 'copy_name((char*)malloc(64), "longstringAAAA", 4096);'
variants = _neighbor_mutate(sample_call)
seen2 = {sample_call}
second_round = [v for v in variants if v not in seen2]
assert second_round, "应至少生成一个邻域变异候选"
assert all(v != sample_call for v in second_round)
assert NEIGHBOR_TOP_K >= 1
print("[22] neighbor variants deduped, exclude first-round seeds; top_k =", NEIGHBOR_TOP_K)

# 23) 保守崩溃判定：退化普通编译仅凭非零退出码不算崩，须有明确标记；
#     sanitizer 在位时非零退出码可采信。
assert not _is_crash(1, "", False), "退化环境空 blob + 非零退出码不应判崩"
assert _is_crash(1, "Segmentation fault (core dumped)", False), "SEGV 文案在退化环境应判崩"
assert _is_crash(1, "", True), "sanitizer 在位时非零退出码可采信"
assert not _is_crash(0, "", True), "退出码 0 不应判崩"
print("[23] conservative crash gate: mark-only fallback when sanitizer missing")

# 23b) 崩溃归属：栈帧映射回目标函数 / sink / harness 包装 / 非法输入。
ASAN_TARGET_SINK = """\
==1234==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000123
READ of size 4 at 0x602000000123 thread T0
    #0 0x7faa in memcpy (.../sanitizer_common_interceptors_memintrinsics.inc:117:11)
    #1 0x7fbb in memcpy (.../string_fortified.h:29:1)
    #2 0x55cc in copy_name /tmp/ws/harness.c:29:5
    #3 0x55dd in seed_0 /tmp/ws/harness.c:33:3
    #4 0x55ee in main /tmp/ws/harness.c:39:1
"""
attr = _attribute_crash(ASAN_TARGET_SINK, "copy_name")
assert attr["attribution"] == "target_sink", attr
assert attr["target_frame"] == {"function": "copy_name",
                                "file": "/tmp/ws/harness.c", "line": 29}
assert attr["sink_frame"]["function"] == "memcpy"
assert attr["crash_class"] == "heap-buffer-overflow"
assert len(attr["frames"]) == 5
assert attr["attribution"] in _ATTRIBUTIONS_ACCEPTABLE

ASAN_TARGET = """\
==1234==ERROR: AddressSanitizer: stack-buffer-overflow
    #1 0x55cc in copy_name /tmp/ws/harness.c:21:5
    #2 0x55dd in seed_0 /tmp/ws/harness.c:33:3
"""
attr2 = _attribute_crash(ASAN_TARGET, "copy_name")
assert attr2["attribution"] == "target", attr2
assert attr2["sink_frame"] is None
assert attr2["target_frame"]["line"] == 21

ASAN_HARNESS = """\
==1234==ERROR: AddressSanitizer: SEGV on unknown address
    #0 0x55ee in main /tmp/ws/harness.c:39:1
"""
attr3 = _attribute_crash(ASAN_HARNESS, "copy_name")
assert attr3["attribution"] == "harness", attr3
assert attr3["target_frame"] is None
assert attr3["attribution"] not in _ATTRIBUTIONS_ACCEPTABLE

ASAN_INPUT_INVALID = """\
==1234==ERROR: AddressSanitizer: negative-size-param: (size=-1)
    #0 0x55cc in copy_name /tmp/ws/harness.c:21:5
"""
attr4 = _attribute_crash(ASAN_INPUT_INVALID, "copy_name")
assert attr4["attribution"] == "input_invalid", attr4
assert attr4["crash_class"] == "negative-size-param"

attr5 = _attribute_crash("no stack frame at all", "copy_name")
assert attr5["attribution"] == "unknown", attr5
print("[23b] crash attribution maps to target / sink / harness / invalid-input")

# 24) LLM 输出解析：合法语句保留，注释/围栏/非本函数调用/重复行丢弃
LLM_RAW = """```c
copy_name((char*)malloc(1), "x", 4096);
// 这是注释
other_func(1);
copy_name((char*)malloc(1), "x", 4096);
copy_name(NULL, NULL, -1)
```"""
parsed = _parse_llm_seeds(LLM_RAW, "copy_name")
assert parsed == [
    "copy_name((char*)malloc(1), \"x\", 4096);",
    "copy_name(NULL, NULL, -1);",
], parsed
assert not any("other_func" in p for p in parsed)
print("[24] llm seed parse: valid kept, noise/dup dropped")

# 25) 种子合并：LLM 排前、去重保序、按上限截断
merged = _merge_seeds(["L1", "L2"], ["H1", "L2"])
assert merged == ["L1", "L2", "H1"], merged
assert _merge_seeds(["a", "b", "c"], cap=2) == ["a", "b"]
print("[25] seed merge: llm-first, dedup, cap")

# 26) LLM 种子提供方：可用假客户端出种子；抛异常 / None 客户端回退空列表
class _FakeResp:
    def __init__(self, content):
        self.content = content


class _FakeLLM:
    def __init__(self, content=None, exc=None):
        self.content, self.exc = content, exc

    def invoke(self, prompt):
        if self.exc:
            raise self.exc
        return _FakeResp(self.content)


good = _llm_seeds(_FakeLLM('copy_name((char*)malloc(1), "x", 4096);'),
                  "copy_name", ["char*", "const char*", "int"], "src", "120")
assert good == ["copy_name((char*)malloc(1), \"x\", 4096);"], good
assert _llm_seeds(_FakeLLM(exc=RuntimeError("boom")), "copy_name", [], "src", "120") == []
assert _llm_seeds(None, "copy_name", [], "src", "120") == []
print("[26] llm provider: seeds on success, empty fallback on error/None")

# 27) 工具链发现 / 本地环境 / 覆盖工具适配（离线，不触发真实编译链接）
import os as _os
_fake_cc = _os.path.abspath(__file__)  # 存在的文件，仅用于命中 DYNCHECK_CC 分支
_os.environ["DYNCHECK_CC"] = _fake_cc
assert dc._toolchain() == _fake_cc, "DYNCHECK_CC 显式路径应优先返回"
_os.environ.pop("DYNCHECK_CC", None)

if _os.name == "nt":
    _fake_cc = r"C:\fake\llvm-mingw\bin\clang.exe"
    _prefix = r"C:\fake\llvm-mingw\bin"
else:
    _fake_cc = "/fake/llvm-mingw/bin/clang"
    _prefix = "/fake/llvm-mingw/bin"
_env = dc._local_env(_fake_cc)
assert _env["PATH"].startswith(_prefix + _os.pathsep)
assert "PATH" in dc._local_env(None)

_tool, _runner = dc._find_gcov_tool(None)
assert _runner in (None, "llvm-cov", "gcov")
# 无工具 / 空目录时导出静默返回，不抛异常、不阻塞主流程
dc._export_gcov(tempfile.mkdtemp(), None, False)
print("[27] toolchain discovery, local env, gcov-tool adaptation")

# 28) sanitizer 收窄：关闭 object-size（避免 malloc(0)/小对象解引用误报）；种子不生成 malloc(0)
assert "0" not in dc._MALLOC_SIZES
assert "object-size" not in " ".join(dc._SANITIZER_FLAGS)
print("[28] UBSan object-size disabled; malloc(0) seed removed")

# 29) CWE 覆盖：476 空指针解引用 / 369 除零纳入 fuzz；401 泄漏 / 457 未初始化不纳入
for cwe in ("476", "369"):
    assert _is_memory_cwe({"cwe": cwe}), f"{cwe} 应纳入动态验证"
for cwe in ("401", "457"):
    assert not _is_memory_cwe({"cwe": cwe}), f"{cwe} 不应纳入动态验证"
print("[29] CWE scope: 476/369 in; 401/457 out")

# 30) NULL 指针种子：指针参数组合含 NULL，且与 malloc / 串字面量组合不重复
calls_null = _gen_calls("use_buf", ["char *buf", "int n"])
assert any("NULL" in c for c in calls_null), "应生成指针位传 NULL 的组合"
assert len(calls_null) == len(set(calls_null)), "种子组合不应重复"
print("[30] NULL-pointer seed present; combinations deduped")

# 31) 新崩溃标记：SIGFPE 文案 / 除零 UBSan / 空指针解引用，退化环境仅凭标记判崩
assert _is_crash(0, "Floating point exception (core dumped)", False)
assert _is_crash(0, "runtime error: division by zero", False)
assert _is_crash(0, "null pointer dereference", False)
print("[31] SIGFPE / divide-by-zero / null-deref crash marks recognized")

# 32) 476 null-deref 归属：栈帧在目标函数 → target，不是非法输入
ASAN_NULL = """\
==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0 (pc 0x0)
    #0 0x55cc in use_buf /tmp/ws/harness.c:10:5
    #1 0x55dd in seed_0 /tmp/ws/harness.c:14:3
"""
attr_null = _attribute_crash(ASAN_NULL, "use_buf")
assert attr_null["attribution"] == "target", attr_null
assert attr_null["target_frame"]["line"] == 10
assert attr_null["attribution"] in _ATTRIBUTIONS_ACCEPTABLE
print("[32] null-deref attributed to target function")

# 33) 真实签名形态：跨行指针返回 / 别名类型跨行 / 属性宏 / C++ 限定名 / 指针返回，
#     主正则或宽松兜底都应提取到函数体并解析参数。
SIGNATURE_CASES = {
    "Defrag4Reassemble": (
        "static Packet *\nDefrag4Reassemble(ThreadVars *tv, DefragTracker *tracker, Packet *p)\n{\n    return NULL;\n}", 3),
    "qla_edif_app_getstats": (
        "static int32_t\nqla_edif_app_getstats(scsi_qla_host_t *vha, struct bsg_job *bsg_job)\n{\n    return 0;\n}", 2),
    "ecma_op_function_call_constructor": (
        "static ecma_value_t JERRY_ATTR_NOINLINE\necma_op_function_call_constructor (vm_frame_ctx_shared_args_t *shared,\n                                   ecma_object_t *scope) {\n  return 0;\n}", 2),
    "ActivationStateToString": (
        "std::string CellularNetwork::ActivationStateToString(\n    ActivationState activation_state) {\n  return \"x\";\n}", 1),
    "parseModule": (
        "mobile::Module FlatbufferLoader::parseModule(\n    mobile::serialization::Module* module, char* end) {\n  return module;\n}", 2),
}
for fname, (code, expect_params) in SIGNATURE_CASES.items():
    body = _extract_function(code, fname)
    assert body is not None, f"{fname} 应提取到函数体"
    m = _FUNC_RE.search(body) or _FUNC_LOOSE_RE.search(body)
    assert m is not None, f"{fname} 签名应被解析"
    assert len(_split_params(m.group("params"))) == expect_params, fname
print("[33) real-signature forms: cross-line/alias/attr-macro/C++ qualified extracted")

# 34) 编译失败分类：外部符号 / 外部函数 / 缺失类型 / 重定义 / 其他；兼容 GCC 弯引号 ‘ ’
cc = _classify_compile_error("undefined reference to 'memcpy'")
assert cc["kind"] == "external_symbol" and "memcpy" in cc["missing"]
cc = _classify_compile_error("implicit declaration of function ‘warn’ [-Wimplicit]")
assert cc["kind"] == "external_function" and "warn" in cc["missing"]
cc = _classify_compile_error("unknown type name ‘dwarf_section’")
assert cc["kind"] == "missing_type" and "dwarf_section" in cc["missing"]
cc = _classify_compile_error("redefinition of 'x'")
assert cc["kind"] == "redefinition"
cc = _classify_compile_error("syntax error near '}'")
assert cc["kind"] == "syntax_or_other"
print("[34] compile-failure classified: external symbol/func/missing type/redefinition/other")

# 35) 指针类型解析：malloc 缓冲按参数类型强转，避免 char* 传给 int*/struct* 触发不兼容指针类型 error
assert _param_ptr_type("int *p") == "int*"
assert _param_ptr_type("const char *src") == "char*"
assert _param_ptr_type("struct bsg_job *job") == "struct bsg_job*"
assert _param_ptr_type("redisReply **r") == "redisReply**"
assert _param_ptr_type("int n") == "void*"
print("[35) pointer cast type follows parameter declaration; non-pointer -> void*")

# 36) harness 消费返回值：非 void 函数种子用 volatile 接收，防止 -O1 消除内存访问；void 直接调用
non_void = "int deref(int *p) { return *p; }"
void_fn = "void cp(char *d, char *s) { while ((*d++ = *s++)); }"
assert not _is_void_return(non_void)
assert _is_void_return(void_fn)
h_nonvoid = _harness([], [], non_void, ["deref((int*)malloc(1));"])
h_void = _harness([], [], void_fn, ["cp((char*)malloc(1), (char*)malloc(1));"])
assert "_dyn_sink" in h_nonvoid and "_dyn_sink" not in h_void
print("[36) non-void return consumed via volatile sink; void called directly")

# 37) UBSan 无栈帧报告：按源位置归 target（除零 / 空指针等无 #0 in 帧的 runtime error）
UBSAN_NO_FRAME = "/tmp/h.c:2:3: runtime error: division by zero\n"
attr_u = _attribute_crash(UBSAN_NO_FRAME, "div0")
assert attr_u["attribution"] == "target", attr_u
assert attr_u["target_frame"]["line"] == 2
assert attr_u["crash_class"] == "division by zero"
print("[37) UBSan frame-less report attributed to target by source line")

# 38) 崩溃标记优先具体类别，runtime error: 仅兜底
assert _crash_mark("ERROR: AddressSanitizer: heap-buffer-overflow ...") == "heap-buffer-overflow"
assert _crash_mark("h.c:2:3: runtime error: division by zero") == "division by zero"
assert _crash_mark("runtime error: something") == "runtime error:"
assert _crash_mark("no marker") == "crash"
print("[38) crash mark prefers concrete type; runtime error: fallback only")

# 39) 跨行签名前缀保留：static/void 单独占一行时，提取结果不得丢掉返回类型/修饰符
#     （否则退化为 implicit-int）；未声明宏/标识符归入 missing_type 并抽出名字。
CROSS_LINE_PREFIX = (
    "static void\n"
    "fillpattern (int type, unsigned char *r, size_t size)\n"
    "{\n    r[0] = type & 0xff;\n}\n"
)
body_prefix = _extract_function(CROSS_LINE_PREFIX, "fillpattern")
assert body_prefix is not None
assert body_prefix.lstrip().startswith("static void"), body_prefix
m_p = _FUNC_RE.search(body_prefix)
assert m_p is not None and m_p.group("ret") == "void"
cc_u = _classify_compile_error(
    "h.c:42:32: error: ‘SECTOR_SIZE’ undeclared (first use in this function)\n"
)
assert cc_u["kind"] == "missing_type" and "SECTOR_SIZE" in cc_u["missing"]
print("[39) cross-line prefix retained; undeclared macro classified as missing_type")

print("SMOKE OK")
