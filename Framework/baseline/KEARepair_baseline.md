# Baseline 论文：KEARepair（知识增强的 Agentic 漏洞修复）

> **论文**：*Knowledge-Enhanced Agentic Vulnerability Repair*
> **作者**：Sicong Cao, Hao Ma, Le Yu, Kangyi Ding, Xiaolei Liu, Terry Yue Zhuo, Bo Wang, Xingwei Lin, Xiaobing Sun, Linzhang Wang, David Lo 等
> **来源**：arXiv:2607.00820v1 [cs.SE], 2026-07
> **本地文件**：`_baseline_extract/repair_kearepair.txt`（PDF 提取文本）

本文档记录该论文的**数据集**、**方法**、**评测指标与效果**，并对照本仓库 MA 的修复端骨架
（`repair/`、`kbcore/`、`tools/rough_judge.py`、`tools/run_detection_cases.py`）。

---

## 1. 论文核心思想（一句话）

现有 LLM 自动漏洞修复（AVR）有两个根本短板：**L1 根因分析不可靠**（靠 LLM 自由推理定位，易幻觉；根因常与修复位置分离）、
**L2 漏洞知识利用不足**（朴素 RAG 只做表层代码相似，忽略根因级逻辑相似）。KEARepair 用三条主线补齐：

1. **双视图知识抽取**：从历史漏洞-修复对，按**数据流 / 控制流**两个视图蒸馏多维知识项，建专用检索库；
2. **事实 grounding 的 ReAct 诊断**：工具增强的诊断 Agent 用静态分析工具采集**已验证程序事实**做根因诊断，降低幻觉；
3. **知识级 RAG 补丁生成 + 闭环迭代**：按视图生成语义查询检索历史范例，合成补丁；补丁经 PoC 安全测试 + 功能测试闭环验证，失败则反馈回修。

三阶段紧耦合：知识库构建 → 事实-grounded 诊断 → 知识增强补丁生成与闭环精炼。

---

## 2. 数据集

| 数据集 | 用途 | 规模 / 覆盖 | 说明 |
| --- | --- | --- | --- |
| **VUL4C** | **主评测集**（C/C++ 修复） | 68 个真实 C/C++ 漏洞，各配 PoC 与测试用例；剔除 13 个约束/学习类基线无法处理的 → **最终 55 个 CVE**，覆盖 **10 款软件产品、6 类漏洞** | 六类：**BO** 缓冲区溢出、**IO** 整数溢出、**DZ** 除零、**UAF** 释放后使用、**NPD** 空指针解引用、**IL** 无限循环 |
| **PATCHEVAL** | **跨语言泛化**评测 | **173** 漏洞：Go 62 / JS 47 / Py 64；分 **PoC-only** 与 **PoC & Unit** 两档 | 验证修复能力跨语言迁移；最优档 **148/173 = 85.55%** |
| **PrimeVul**（知识库语料） | **离线建库**检索范例 | **5,480** 漏洞-修复对，**130** 类 CWE，来自 **754** 个开源项目 | 离线用 GPT-5-mini 蒸馏知识项；与评测集去重防泄漏 |

> 对照本仓库：MA 修复端 held-out 评测集为 **extractfix 24 对 + zeroday 97 对**（`repair_eval_cases.jsonl`，121 条索引），
> 建库语料为 **PatchDB 306 对**（`patchdb_cvefixes_for_appatch_train/`）；尚未接入 VUL4C 口径的 PoC/测试用例闭环。

**对比基线（8 个 AVR）**：VulRepair（V.R.）、VulMaster（V.M.）、VulnFix（V.F.）、ExtractFix（E.F.）、LoopRepair（L.R.）、
APPatch（AP.）、PatchAgent（P.A.）、San2Patch（S.P.）。学习类基线在 VulRD 去重后 80/20 切分训练验证；
LLM/Agent 类用与本方法相同的 backbone 保证公平对比。

---

## 3. 方法三阶段

### 3.1 漏洞知识库构建（离线）

受"多数漏洞可从控制流/数据流视角建模"启发，按**双视图**独立抽取知识，每视图蒸馏三类五个知识项：

- **Root Cause**：对比漏洞版与修复版，定位根本安全问题；
- **Vulnerable Behaviors**：不安全行为，分三个视角——
  - **Sensitive APIs**：漏洞通常源于误用的基础操作（如 `malloc`）；
  - **Taint Flow**：不可信输入从入口如何传播到敏感 sink（数据流视图）；
  - **Control Branch**：触发漏洞的具体控制条件与路径（控制流视图）；
- **Fixing Strategies**：从漏洞-修复对归纳修复方案。

产出结构化 JSON：`view_type, root_cause, risky_calls, taint_flow`（仅数据流）、`control_branch`（仅控制流）、`fixing_strategy`。
再做**知识抽象**：把具体方法名/变量名/类型泛化，得到不绑定实现细节的通用知识。存储用 **all-MiniLM-L6-v2** 把 root cause 编码为 384 维向量，其余知识项与漏洞-修复对作为元数据，**Faiss** 检索。

### 3.2 事实-Grounded Agentic 诊断（在线）

诊断 Agent 走 **ReAct** 循环（thought-action-observation），配三个专用静态分析工具（tree-sitter 解析）：

- **`trace_data_flow(v, stmt)`**：沿预计算 def-use 链反向遍历，返回变量 `v` 在语句 `stmt` 的过程内污点传播路径；验证不可信/未校验/不安全值能否影响危险操作；
- **`is_path_reachable(s, t, v)`**：返回从源语句 `s` 到目标语句 `t` 的过程内控制流路径，报告涉及语句、分支谓词、与 `v` 相关的支配条件；验证可疑操作在特定控制条件下是否可达、目标前是否已遇校验；
- **`inspect_api_usage(call)`**：返回敏感 API 调用的语法使用上下文（被调用者、接收对象、参数、返回值、外层函数、周边语句）；本地定义的 API 进一步返回其实现切片。

ReAct 循环最多 **K=15** 轮，直到拿足程序事实。事实整理成结构化诊断报告，作为后续补丁生成依据。

### 3.3 知识级检索增强补丁生成 + 闭环精炼

- **视图专属查询生成**：不用漏洞代码直接做查询，而是让 LLM 基于诊断报告生成**根因级**双视图语义查询，检索高层共性范例；
- **级联知识检索**：检索打分 `f_φ(q, d_i) = λ·Cos(q_code, d_code_i) + (1−λ)·BM25(q_beh, d_beh_i)`，默认 **λ=0.3**（代码相似度权重低，行为/根因相似度权重高，避免照搬表层代码）；
- **补丁生成**：范例 + 蒸馏知识项并入提示词合成补丁；
- **闭环验证（两步从严）**：先重放触发 **PoC**（安全测试），再跑 **测试套件**（功能测试）；任一不过，把失败反馈给修复 Agent 进入下一轮。默认最多 **N=5** 轮交互迭代。补丁行号/上下文由确定性最小编辑距离启发式校正，减少幻觉行号。

---

## 4. 评测指标

- **Repair Rate（修复率，主指标）**：`a/b × 100%`，`a` = 至少存在一个**可编译**补丁、且**通过 PoC 安全测试**并**通过功能测试**（单元测试套件）的漏洞数；`b` = 参评漏洞总数。
- **Avg Iter.**：平均交互迭代轮数；**Avg Cost**：平均每漏洞 API 成本（USD，按 token 用量，不论成败）；**Time Overhead**：单漏洞耗时（min/max/med/avg 秒）。
- **分类型报告**：按 BO / IO / DZ / UAF / NPD / IL 分别报修复数（分子/分母），再汇总 Total。
- **成功判据（Table III）**：仅当存在一个补丁**同时**通过安全测试（PoC）与功能测试（单元套件）记 ✓，否则 ✗。

> 对照本仓库：`repair/intake.py` 已约定 `invalid_baseline` / `entry_skipped` **不进 Repair Rate 分母**（不是"没修好"）；
> 但当前分子口径停留在**检索候选命中 / 人工判同类**（`tools/rough_judge.py`、`repair/report.py`），尚未接入"可编译 + PoC 通过 + 功能测试通过"的闭环判定。

---

## 5. 达到的实验效果

### 5.1 各 backbone 修复率与分类型（Table I，VUL4C，55 个 CVE）

列序：BO(38) / IO(6) / DZ(5) / UAF(2) / NPD(2) / IL(2) / Total。

| 架构 | Backbone | BO | IO | DZ | UAF | NPD | IL | Total |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Standalone | GPT-5.1 | 18/38 | 3/6 | 2/5 | 1/2 | 0/2 | 0/2 | 24/55 |
| Standalone | Claude-Sonnet-4-6 | 21/38 | 3/6 | 2/5 | 2/2 | 1/2 | 1/2 | 30/55 |
| Standalone | Gemini-3.1-Pro | 16/38 | 5/6 | 2/5 | 0/2 | 0/2 | 1/2 | 24/55 |
| Standalone | Qwen3.5-Plus | 19/38 | 3/6 | 1/5 | 2/2 | 1/2 | 1/2 | 27/55 |
| Standalone | DeepSeek-V3.2 | 16/38 | 5/6 | 1/5 | 1/2 | 0/2 | 1/2 | 24/55 |
| **KEARepair** | GPT-5.1 | 30/38 | 6/6 | 4/5 | 2/2 | 2/2 | 2/2 | **46/55** |
| **KEARepair** | Claude-Sonnet-4-6 | 30/38 | 6/6 | 3/5 | 1/2 | 2/2 | 2/2 | 44/55 |
| **KEARepair** | Gemini-3.1-Pro | 30/38 | 6/6 | 4/5 | 2/2 | 2/2 | 2/2 | **46/55** |
| **KEARepair** | Qwen3.5-Plus | 28/38 | 6/6 | 3/5 | 1/2 | 2/2 | 1/2 | 41/55 |
| **KEARepair** | DeepSeek-V3.2 | 29/38 | 4/6 | 2/5 | 1/2 | 2/2 | 2/2 | 40/55 |

- GPT-5.1 / Gemini-3.1-Pro 最优：**46/55 = 83.64%**；Claude 80.00%（44/55）；Qwen 74.55%（41/55）；DeepSeek 72.73%（40/55）。
- 两类最难：BO 38 例占比最大；UAF/NPD/IL 样本仅 2 例，分数方差大。

### 5.2 效率成本（Table II，KEARepair）

| Backbone | Repair Rate% | Avg Iter. | Time Min | Time Max | Time Med | Time Avg(s) | Avg Cost($) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| GPT-5.1 | 83.64 | 1.70 | 8 | 398 | 25 | 61.24 | 1.15 |
| Claude-Sonnet-4-6 | 80.00 | 1.89 | 7 | 529 | 27 | 68.80 | 1.38 |
| Gemini-3.1-Pro | 83.64 | 1.20 | 5 | 409 | 22 | 49.43 | 0.30 |
| Qwen3.5-Plus | 74.55 | 1.54 | 9 | 527 | 22 | 62.15 | 0.12 |
| DeepSeek-V3.2 | 72.73 | 1.60 | 7 | 507 | 32 | 75.60 | 0.09 |

- Gemini-3.1-Pro 性价比最优：83.64% 修复率，单漏洞 49.43s、$0.30；DeepSeek 最便宜（$0.09）但修复率较低。

### 5.3 与 SOTA 基线对比（Table III，Total / 55）

| V.R. | V.M. | V.F. | E.F. | L.R. | AP. | P.A. | S.P. | **K.R.** |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 6 | 4 | 12 | 1 | 30 | 27 | 39 | 36 | **46** |

- 较最强基线 PatchAgent 多修 **7** 个（+17.95%）；较同为 RAG 范式的 APPatch 多修 **19** 个（46 vs 27，+70.37%）。
- 学习类基线极弱：VulMaster 仅 4/55（7.27%）；约束类 VulnFix 21.82%（12/55）。
- KEARepair 能修出 9 个 PatchAgent 修不了的独有 CVE；较 LoopRepair / APPatch 分别多修 18 / 20 个独有漏洞。

### 5.4 消融实验（Table IV，Total / 55）

| 变体 | BO | IO | DZ | UAF | NPD | IL | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **KEARepair (Full)** | 30/38 | 6/6 | 4/5 | 2/2 | 2/2 | 2/2 | **46/55** |
| w/o Retrieval (CF) | 26/38 | 4/6 | 2/5 | 2/2 | 1/2 | 1/2 | 36/55 |
| w/o Retrieval (DF) | 24/38 | 4/6 | 3/5 | 1/2 | 2/2 | 1/2 | 35/55 |
| w/o Retrieval | 22/38 | 3/6 | 2/5 | 2/2 | 1/2 | 0/2 | 30/55 |
| w/o Diagnosis | 26/38 | 5/6 | 4/5 | 1/2 | 2/2 | 0/2 | 38/55 |
| w/o Iteration | 19/38 | 1/6 | 3/5 | 1/2 | 1/2 | 1/2 | 26/55 |

- **反馈迭代贡献最大**：去掉迭代 46→26（−76.92% 相对），单轮修复往往不够；
- 双视图检索缺一不可：单视图 CF 46→36（−21.74%）、DF 46→35（−23.91%）；整路检索去掉 46→30；
- 去掉诊断 grounding 46→38。

### 5.5 跨语言泛化（Table V，PATCHEVAL，173）

- 分 Go 62 / JS 47 / Py 64，两档：**PoC-only**（仅安全测试）与 **PoC & Unit**（安全 + 功能测试）。
- 最优档 **148/173 = 85.55%**；通用 SWE-Agent 接入后不升反降，说明需要领域专用 Agent。
- 注：原文表格跨语言逐模型数字排版交错，逐格数字以原文 Table V 为准；本表只固化汇总口径。

---

## 6. 实验配置

| 项 | 设置 |
| --- | --- |
| 默认 backbone | Gemini-3.1-Pro-Preview（性价比最优）；知识库离线蒸馏用 GPT-5-mini-2025-08-07 |
| 检索权重 | λ = 0.3（代码 Cos 0.3 / 行为 BM25 0.7），敏感性分析 0→1 步长 0.1 |
| 诊断 ReAct 轮数 | K = 15 |
| 补丁迭代上限 | N = 5 轮 |
| 生成配置 | temperature = 0（支持的模型），其余默认 |
| 运行隔离 | 每个漏洞独立 Docker 容器，自动脚本先编译、再跑 PoC 与单元测试 |
| 硬件 | Ubuntu 22.04.5，AMD Ryzen 7 5700G，128GB RAM，1× A100 80GB |

---

## 7. 与我们的实验框架对比

| 维度 | KEARepair（论文） | 我们的框架（本仓库） |
| --- | --- | --- |
| **知识抽取** | 双视图（数据流/控制流）五知识项，离线蒸馏 + 抽象 + Faiss 向量库 | `kbcore/pairs.py` 扫描 PatchDB 306 对入库；`repair/query.py`、`retrieve.py` 双视图检索（`data_flow`/`control_flow`），cos + BM25 打分 |
| **根因诊断** | ReAct 诊断 Agent，三工具（污点追踪 / 可达路径 / API 用法）采集已验证事实 | `repair/facts.py` 有 reach/taint 事实结构；`analysis_backends.py` 为抽象接口，**符号/污点后端未注册真实引擎**（`unavailable`） |
| **补丁生成** | 知识级 RAG 检索范例 + 知识项提示合成补丁 | 修复端主路径止于**检索候选**（`repair/intake.py` → `retrieve.py`），`fix_suggestion` 为建议字段，**未闭环生成补丁** |
| **闭环验证** | 重放 PoC → 跑测试套件，失败反馈回修，最多 5 轮 | 检测端有 `dynamic_check` 崩溃复现 / 注入探针；修复端**尚无 PoC 重放 + 功能测试闭环**，分子先按终局 `success` 判定，三关（compile/poc/test）判据已在 `repair_metrics.attempt_passes` 预留 |
| **评测数据集** | VUL4C 55 CVE（6 类）；PATCHEVAL 173 跨语言 | extractfix 24 对 + zeroday 97 对（CWE 125/190/401/457/476/787）；无 PoC/测试用例挂接 |
| **修复指标** | Repair Rate（可编译 + PoC + 功能测试）、分类型、Avg Iter/Cost | 指标口径已落地：`repair/repair_metrics.py`（分母排除 `invalid_baseline`/`entry_skipped`，分类型 BO/IO/DZ/UAF/NPD/IL + by_cwe，Avg Iter/Secs）；分子闭环判定待补丁生成与 PoC/测试挂接后由 `attempts` 接管 |
| **检索打分** | λ 加权 Cos(代码) + BM25(行为)，λ=0.3 | `retrieve.py` 已有 cos/bm25 混合，权重口径待对齐 |

**可借鉴点（把论文当 baseline）：**

1. **闭环验证口径**：Repair Rate 分子必须是"可编译 + PoC 安全测试通过 + 功能测试通过"。当前修复端应补一个可插拔的验证环节（先接检测端已有的 `dynamic_check` 崩溃复现作为 PoC 重放骨架），失败回喂修复 Agent 迭代。
2. **分类型报告**：评测按 BO/IO/DZ/UAF/NPD/IL 分组；MA 当前按 CWE 分组，可建立 CWE→漏洞类型映射（125/787→BO，190→IO，369→DZ，416→UAF，476→NPD，617/IL 视情况）。
3. **诊断 grounding 落地**：论文三工具对应 MA 的污点追踪/可达路径/API 用法；`analysis_backends` 需注册真实后端（或先用 tree-sitter 过程内 def-use/控制流切片兜底），否则根因仍退回 LLM 自由推理。
4. **双视图检索缺一不可**：消融显示单视图检索明显掉点；MA 已分 `data_flow`/`control_flow` 双视图，应保证两视图都参与检索与打分，不要退化成单视图。
5. **迭代反馈最关键**：消融中去掉迭代掉幅最大（46→26）；若 MA 后续做补丁生成，必须保留"验证失败→反馈回修"的闭环，而非单轮出补丁。
6. **跨过程/跨文件是共同盲区**：论文指出函数级知识库抓不到跨文件依赖，imageworsener 6 个 CVE 需多文件协同改动、所有方法均失败；MA 当前仅读单文件，跨文件漏洞需显式标注为盲区。

---

## 8. 引用来源

- 数据集与规模：VUL4C 68→55 CVE、10 产品 6 类型；PATCHEVAL 173（Go/JS/Py）；知识库 PrimeVul 5,480 对/130 CWE/754 项目（§III、§V-C、§VI-E）
- 方法三阶段：双视图知识抽取（§IV-B）、ReAct 诊断三工具（§IV-C）、知识级 RAG 与闭环迭代（§IV-D）
- 指标定义：Repair Rate = a/b×100%（§V-D）；成功判据（§VI-B Table III）
- 结果：Table I 分类型修复率、Table II 成本、Table III vs 8 基线、Table IV 消融、Table V 跨语言
- 配置：λ=0.3、K=15、N=5、Docker 隔离（§VI-E、§IV）
- 我们框架：`repair/`、`kbcore/`、`tools/rough_judge.py`、`tools/run_detection_cases.py`、`analysis_backends.py`
