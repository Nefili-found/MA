# -*- coding: utf-8 -*-
"""WSL 端到端冒烟：直接调用 dynamic_check / injection_runtime，记录真实编译运行结果。

不依赖 LLM（无 Key 时自动回退启发式种子）。逐条捕获异常，全部打印证据要点。
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from tools.dynamic_check import dynamic_check
from tools.injection_runtime import injection_runtime


MEM_VULN = """
#include <string.h>
void copy_name(char *dst, const char *src, int len) {
    memcpy(dst, src, len);
}
"""

MEM_GUARDED = """
#include <string.h>
static int clamp_len(int n) { return n < 0 ? 0 : (n > 1 ? 1 : n); }
void copy_name(char *dst, const char *src, int len) {
    memcpy(dst, src, clamp_len(len));
}
"""

CMD_VULN = """
#include <stdlib.h>
void run_cmd(const char *cmd) {
    system(cmd);
}
"""

CMD_GUARDED = """
#include <stdlib.h>
void run_cmd(const char *cmd) {
    const char *allow[] = {"ls", "pwd", NULL};
    for (int i = 0; allow[i]; i++) {
        /* 仅白名单命令，外部输入不直接拼接进 shell */
    }
    system("ls");
}
"""

SQL_VULN = """
#include <stdio.h>
#include <string.h>
char *query_user(const char *name) {
    static char sql[256];
    snprintf(sql, sizeof(sql), "SELECT * FROM users WHERE name = '%s'", name);
    return sql;
}
"""

SQL_GUARDED = """
#include <stdio.h>
char *query_user(const char *name) {
    /* 参数化：外部名不进入语句文本 */
    static char stmt[64];
    snprintf(stmt, sizeof(stmt), "SELECT * FROM users WHERE name = ?");
    (void)name;
    return stmt;
}
"""

SQL_EXEC_VULN = """
#include <sqlite3.h>
int query_user(sqlite3 *db, const char *name) {
    char sql[256];
    snprintf(sql, sizeof(sql), "SELECT count(*) FROM probe_t WHERE note = '%s'", name);
    sqlite3_stmt *st = NULL;
    int n = 0;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) n = sqlite3_column_int(st, 0);
        sqlite3_finalize(st);
    }
    return n;
}
"""

CASES = [
    ("memcpy-overflow", "119", "copy_name", MEM_VULN, "dynamic", "内存越界正例（期望 accept/crash）"),
    ("memcpy-guarded", "119", "copy_name", MEM_GUARDED, "dynamic", "内存钳制反例（期望 uncertain/safe，不崩）"),
    ("cmd-system", "78", "run_cmd", CMD_VULN, "runtime", "命令注入正例（期望 accept/reproduced）"),
    ("cmd-guarded", "78", "run_cmd", CMD_GUARDED, "runtime", "命令白名单反例（期望 uncertain）"),
    ("sql-concat", "89", "query_user", SQL_VULN, "runtime", "SQL 拼接 build 型正例（期望 accept/reproduced）"),
    ("sql-guarded", "89", "query_user", SQL_GUARDED, "runtime", "SQL 参数化 build 型反例（期望 uncertain）"),
    ("sql-exec", "89", "query_user", SQL_EXEC_VULN, "runtime", "SQL exec 型正例（接收 sqlite3*，回传行数）"),
]


def main() -> int:
    for cid, cwe, fn, code, tool, desc in CASES:
        hyp = {"finding_id": cid, "cwe": cwe, "location": {"function": fn}}
        ctx = {"file": f"{cid}.c", "code": code}
        print(f"\n=== {cid} | {desc}")
        try:
            if tool == "dynamic":
                r = dynamic_check(hyp, ctx)
            else:
                r = injection_runtime(hyp, ctx, enabled=True)
            ev = r.get("evidence") or {}
            print(f"verdict={r.get('verdict')} conf={r.get('confidence')} outcome={r.get('outcome')}")
            print(f"reason={r.get('reason')}")
            for k in ("crash_type", "probe_type", "mode", "reproduced", "trigger_call", "canary", "seed_index", "sanitizer"):
                if k in ev:
                    print(f"  {k}={ev[k]}")
            if "sanitizer_log_tail" in ev:
                print("  --- sanitizer_log_tail ---")
                print(ev["sanitizer_log_tail"])
            if "compile_tail" in ev:
                print("  --- compile_tail ---")
                print(ev["compile_tail"])
        except Exception as exc:
            print(f"EXC {type(exc).__name__}: {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
