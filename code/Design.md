
## 一、项目目标

**自动化**将固件中与协议处理相关的代码：

1. **识别与抽取**：找到协议入口点和潜在危险函数（sink）。
2. **切片与反编译**：对协议路径进行功能切片，生成可独立编译的代码。
3. **状态建模与模糊测试准备**：为每条路径合成最小固件状态模型，并自动生成 libFuzzer driver。
4. **一键编译与修复**：使用 clang-fuzzer 工具链不断尝试编译并修复错误。

目标协议：**HTTP、WebSocket、SIP、FTP、AMQP** 等应用层通信协议。

---

## 二、核心创新：有界路径语义合约（Bounded Path Semantic Contract）

### 2.1 为什么需要 SPSC

固件模糊测试面临一个根本矛盾：

> **IDA 反编译输出是不完备的** — 变参调用丢失、类型信息退化、控制流被 goto 扁平化。直接基于反编译代码做 fuzzing 会丢失关键的 source-to-sink 语义。
>
> **LLM 代码重构是不确定的** — 同一条路径，LLM 可能生成语义等价但结构不同的代码，也可能错误地引入或删除漏洞。仅依赖 LLM 的 fidelity 自评不可审计。

Firm-Slice-Fuzz 的核心创新是 **有界路径语义合约（SPSC, Symbolic Path Semantic Contract）**：一种轻量的、确定性的、有界的符号行为描述，作为反编译原始代码和 LLM 重建代码之间的 **可审计语义桥梁**。

### 2.2 SPSC 的定义

SPSC 是从一个 C 函数中选定的执行路径提取的有界符号模型：

```
对一个函数 f 的选定路径 π，有界执行产生：
  C_π = <A, PC_π, F_π, E_π, O_π, Safe_π>

其中：
  A       — 输入和初始状态假设
  PC_π    — 路径条件（路径可达的布尔谓词）
  F_π     — 最终符号状态变换器
  E_π     — 规范化事件序列（call/sink/cleanup/return）
  O_π     — 可观测输出（返回值、sink 参数、输出缓冲区）
  Safe_π  — 安全断言（初始化、越界、空指针等）
```

每份 SPSC 都在显式的 **有界范围** 内建模：

| 边界 | 默认值 | 说明 |
|------|--------|------|
| `max_steps` | 4096 | 最大执行步数 |
| `loop_unroll` | 8 | 循环展开次数 |
| `max_string_length` | 4096 | 符号字符串最大长度 |
| `max_heap_objects` | 32 | 符号堆对象上限 |

### 2.3 SPSC 在 Pipeline 中的角色

SPSC 不只是一个中间产物，它是**整个 pipeline 的语义锚点**：

```
                     ┌──────────────────────────────┐
                     │  Original SPSC               │
                     │  (从 IDA 反编译 C 中提取)      │
                     └──────────┬───────────────────┘
                                │ 有界等价性验证
                                ▼
                     ┌──────────────────────────────┐
                     │  Reconstructed SPSC           │
                     │  (从 Agent4 重建 C 中提取)     │
                     └──────────┬───────────────────┘
                                │
          ┌─────────────────────┼─────────────────────┐
          │                     │                     │
          ▼                     ▼                     ▼
  ┌──────────────┐   ┌──────────────────┐   ┌──────────────────┐
  │ 准入控制     │   │ 修复反馈          │   │ 审计证据          │
  │ Original vs  │   │ SPSC 发现反例时   │   │ SPSC + digests   │
  │ Reconstructed│   │ 驱动 Agent4 修复  │   │ 构成可审计的      │
  │ 等价性 →     │   │ 循环              │   │ 语义等价链        │
  │ campaign     │   │                   │   │                   │
  │ eligibility  │   │                   │   │                   │
  └──────────────┘   └──────────────────┘   └──────────────────┘
```

**核心原则**：SPSC 等价性验证是确定性的、可审计的。LLM 可以辅助代码重构，但**不能声明重构正确** — 正确性由 SPSC 门控决定。

---

## 三、SPSC 驱动的 Pipeline 架构

```mermaid
flowchart TD
    Binary["固件二进制"]
    Export["IDA-NO-MCP 导出\nimports / exports / strings / decompile"]

    subgraph Global["全局分析阶段：构建 Original SPSC"]
        A1["Agent1\n入口函数识别"]
        A2["Agent2\n漏洞类型感知 sink 识别"]
        DG["Discovery evidence gate"]
        A3["Agent3\n确定性 entry-to-sink\ncall graph slicing"]
        SG["Slicing gate"]
        OSPSC["构建 Original SPSC\n从 IDA decompile C 提取\n轻量级符号路径合约"]
        A35["Agent3.5\nLLM semantic analyst\n漏洞可能性排序"]
        TopK["Coverage-aware Top-K\nsemantic contract selection"]
    end

    subgraph Campaign["Per-contract campaign：SPSC 验证 + Fuzzing"]
        subgraph SPSC_Gate["SPSC 等价性验证"]
            A4["Agent4\nLLM 代码重构\n+ 变参恢复 + 依赖补全"]
            RSPSC["构建 Reconstructed SPSC\n从 Agent4 生成 C 提取"]
            EQ["有界等价性验证\nOriginal SPSC vs\nReconstructed SPSC"]
            LLMEval["LLM Evaluator\n7 规则语义检查"]
            CC["Clang Compile Check\n语法验证"]
            REPAIR["修复循环\n失败时最多重试 N 次"]
        end
        RG["Reconstruction gate\nLLM + Compile + SPSC"]
        A45["Agent4.5\nfirmware_state_model 合成\n环境变量 / 文件系统 / sink hook"]
        STG["State-model gate"]
        A5["Agent5\nstate-aware libFuzzer harness"]
        HG["Harness gate"]
        A6["Agent6\n编译与自修复"]
        CG["Compilation gate"]
        A7["Agent7\nstate-aware seeds"]
        A8["Agent8\nFuzz campaign + evidence"]
        PG["Campaign evidence gate"]
    end

    Summary["全局 campaign summary\ncrash / sink observation / replay evidence"]

    Binary --> Export
    Export --> A1 & A2
    A1 --> DG --> A3
    A2 --> DG
    A3 --> SG --> OSPSC --> A35 --> TopK
    TopK --> A4
    A4 --> RSPSC --> EQ
    A4 --> CC
    A4 --> LLMEval
    EQ & CC & LLMEval --> RG
    RG -- 等价性失败 --> REPAIR --> A4
    RG -- 等价性通过 --> A45
    A45 --> STG --> A5
    A5 --> HG --> A6
    A6 --> CG --> A7
    A7 --> A8 --> PG --> Summary
```

当前 pipeline 不是简单的线性“入口到 fuzz binary”转换，而是两层执行模型：

1. **全局分析阶段（构建 Original SPSC）**：对一个 firmware application 统一执行 IDA-NO-MCP 导出、entry discovery、sink discovery、call graph slicing、semantic contract 构建、**Original SPSC 提取** 和漏洞可能性排序。该阶段输出高召回的 `slices[]`、`semantic_contracts[]`（每个合约附带 `symbolic_path_contract_refs`）和 `candidate_rankings[]`。
2. **Per-contract campaign 阶段（SPSC 验证 + Fuzzing）**：只对 Top-K semantic contracts 执行 Agent4 重构、**Reconstructed SPSC 提取 + 有界等价性验证**、状态建模、harness 生成、编译、seed 生成和 fuzz campaign。每个 contract 使用稳定的 `contract_id`，输出目录为 `contracts/<contract_id>/`。

---

### 3.1 SPSC 提取流程

SPSC 自动从 C 源码中提取，无需人工干预：

```
decompile/*.c → 词法分析 → 语法解析 → CFG → 条件传播 → SPSC
```

关键步骤：

1. **词法分析** (`_tokens`)：注释剥离 + 正则分词 → `Token(value, pos)` 列表
2. **函数定位** (`_find_function_tokens`)：按名称匹配 + **调用者上下文评分** + sink 别名打分，从多候选函数体中选出正确目标
3. **语法解析** (`_Parser`)：递归下降解析器 → `Stmt` AST（if/loop/switch/goto/label/return/simple）
4. **Switch 解糖** (`_desugar_switch`)：将 `switch/case` 转换为 `if-else-if` 链，case 值映射为 `string_compare:CASE_VALUE:equal` 谓词（比非确定性 `switch_abstraction` 保留更多调度语义）
5. **CFG 编译** (`_compile_cfg`)：AST → 控制流图，goto 延迟解析
6. **别名收集** (`_collect_aliases`)：追踪 `var = func(...)` 赋值，使后续条件分析能识别 `if (v5)` → `call_result:sub_40cd50:truthy`
7. **条件传播** (`_propagate_event_conditions`)：worklist 算法沿 CFG 传播 DNF 路径条件
8. **关键函数感知折叠** (`_collapse_prefix`)：根据合约上下文（`semantic_obligations` + `call_path` + `input_dependency_hypothesis`）决定哪些 `call_result:func:xx` 原子必须保留，避免 auth/parse/dispatch 信息被折叠

### 3.2 有界等价性验证

`check_bounded_semantic_equivalence()` 比较 Original SPSC 和 Reconstructed SPSC：

```
    Original SPSC          Reconstructed SPSC
         │                        │
         ├── assumptions          ├── assumptions
         ├── path_condition       ├── path_condition
         ├── sink_events          ├── sink_events
         ├── observable_outputs   ├── observable_outputs
         ├── final_state          ├── final_state
         └── safety_assertions    └── safety_assertions
                │                        │
                └─────────┬──────────────┘
                          ▼
              有界等价性检查公式：
              Φ_bad = A ∧ (
                  (PC_o ⊕ PC_r)                     -- 路径域不匹配
                  ∨ (PC_o ∧ PC_r ∧ O_o ≠ O_r)      -- 可观测输出不匹配
                  ∨ (PC_o ∧ PC_r ∧ P(F_o) ≠ P(F_r)) -- 最终状态不匹配
                  ∨ (PC_o ∧ PC_r ∧ α(E_o) ≠ α(E_r)) -- 事件迹不匹配
                  ∨ (PC_o ∧ PC_r ∧ ¬Safe_r)          -- 重建代码不安全
              )
```

验证结果决定合约的 campaign eligibility：

| 结果 | 含义 | Campaign 影响 |
|------|------|--------------|
| `bounded_path_equivalent` | 双向路径域 + 可观测 + 状态 + 事件 + 安全等价 | 满足 SPSC 准入要求 |
| `semantic_mismatch` | 存在反例 | 阻断 campaign，驱动修复循环 |
| `unsupported_semantics` | 超出当前验证器能力（如大域非同一表达式） | 阻断 eligibility |
| `not_generated` | SPSC artifact 缺失 | 阻断 eligibility |

---

## 四、各 Agent 角色（以 SPSC 数据流组织）

### 4.1 全局分析阶段：构建 Original SPSC

#### Agent1：协议入口函数识别

* **职责**：从 IDA-NO-MCP 导出的本地分析上下文中识别外部可达的协议入口函数，输出 `entry_points[]`。
* **方法**：结合导入表、字符串、decompile header 和函数上下文识别 HTTP/CGI/socket/file/env 等输入入口。
* **与 SPSC 的关系**：Agent1 定义的 entry 是 SPSC 路径的起点。没有 entry 就无法构造 `entry → sink` 路径合约。

#### Agent2：Sink 函数识别

* **职责**：基于结构化 `SINK_DB` taxonomy 识别安全相关 sink，绑定漏洞类型、evidence requirements 和 harness guidance。
* **确定性执行**：直接匹配 `imports.txt`（high 置信度）和 `decompile/*.c` header（medium 置信度）；识别 firmware wrapper sink。
* **与 SPSC 的关系**：Agent2 定义的 sink 是 SPSC 路径的终点。SPSC 的 `sink_events` 使用 Agent2 的别名信息匹配汇调用。

#### Agent3：调用图切片 + Original SPSC 提取

* **职责**：构建 call graph，对 Agent1 entry 和 Agent2 sink 构造 entry-to-sink slices 与 semantic contracts。之后由 runner 自动提取 **Original SPSC**。
* **流程**：
  1. 过滤掉与 Agent1 entry 重叠的 sink，避免 `entry == sink`。
  2. Reverse sink reachability 排除不可达 pair。
  3. Bounded BFS（默认 `max_paths_per_sink=8`、`max_path_depth=32`）。
  4. Coverage-aware selection（先覆盖 entry → class diversity → quality fill）。
  5. **自动提取 Original SPSC**：runner 调用 `construct_original_spsc_artifacts()`，从 `decompile/*.c` 为每个合约的 pre-sink 函数提取 SPSC，写入 `phase_02/spsc/`。
* **与 SPSC 的关系**：这是 **Original SPSC** 的生成阶段。每个 semantic contract 获得 `symbolic_path_contract_refs`，指向其原始符号路径合约。

#### Agent3.5：LLM Semantic Analyst

* **职责**：对 Agent3 输出的 contracts 进行漏洞可能性和重构优先级评分。
* **输入**：compact contract metadata、bounded decompile snippets、artifact refs（不接收完整 pipeline state）。
* **输出**：`candidate_rankings[]`，runner 合并后选取 Top-K contracts 进入 Agent4 重构 + SPSC 验证阶段。
* **与 SPSC 的关系**：Agent3.5 评分越高，合约越有可能进入 SPSC 验证阶段。但 Agent3.5 **不能** 跳过 SPSC 验证 — 即使评分极高的合约，也必须通过有界等价性检查才能获得 campaign eligibility。

### 4.2 Per-Contract Campaign 阶段：SPSC 验证 + Fuzzing

#### Agent4：代码重构 + SPSC 等价性验证 + 修复循环

* **职责**：
  * 对选中的单个 semantic contract 执行代码重构和依赖补全
  * 执行 **SPSC 等价性验证**（LLM evaluator + clang + SPSC gate）
  * 验证失败时进入修复循环

* **Prompt 优化**：
  * 反编译源码内联（<8KB 直接嵌入 prompt → 节省 ~30-60s 工具调用）
  * 变参调用证据去重（`varargs_dataflow_suspicion` 按 `(function, callee, format_string)` 键去重）
  * `expected_source_influence` 在与 `positive_evidence` 重复时省略（~0.5KB 节省）
  * 超时默认值：主调用 600s，修复尝试 300s

* **SPSC 等价性验证流程**：

  ```
  Agent4 生成 C 源码
      │
      ├──► LLM Evaluator（7 规则）
      │    source_files ✓ syntax_usability ✓ control_flow ✓
      │    varargs_dataflow ✓ argument_count ✓ parity ✓ eligibility ✓
      │
      ├──► Clang Compile Check（-fsyntax-only）
      │
      └──► SPSC Equivalence Gate
           construct_reconstructed_spsc_artifacts() → Reconstructed SPSC
           check_bounded_semantic_equivalence(Original, Reconstructed)
            |
            ├── bounded_path_equivalent → ✓ 通过
            ├── semantic_mismatch → ✗ 反例 → 修复循环
            └── unsupported_semantics → ✗ 超出验证能力
  ```

* **修复循环**：
  * **有现有源文件**：`recovery_mode=true`，Agent4 收到 `recovery_hints` 和验证失败详情，局部编辑。
  * **无现有源文件**（如首次超时）：`recovery_mode=false`，使用 2x 超时从头重新生成。
  * 默认最多 2 次修复尝试。

* **输入/输出**：

  ```json
  // 输入
  {
    "input_view_version": 2,
    "selected_contract": {"contract_id": "...", "entry": {...}, "sink": {...}, "call_path": [...], ...},
    "decompile_files": [{"function": "servicecgi_main", "addr": "0x40CDF8", "path": "...", "source": "/* inlined C */"}],
    "reconstruction_control_flow_evidence": {...},
    "reconstruction_semantic_evidence": {...},
    "call_argument_count_evidence": {...}
  }

  // 输出
  {
    "status": "success",
    "source_files": ["/output/servicecgi_main.c"],
    "fidelity": "real_with_dependency_stubs",
    "campaign_eligible": true,
    "source_to_sink_complete": true,
    "reconstruction_repair": {"attempted": true, "attempt_count": 1, "status": "repaired"},
    "symbolic_equivalence_gate": {"equivalence_status": "bounded_path_equivalent", ...}
  }
  ```

#### Agent4.5：Firmware State Model

* **职责**：将重构代码和选中的 entry-to-sink semantic contract 转换为可执行的 `firmware_state_model`。
* **模型内容**：环境变量、文件系统 fixtures、firmware-to-host path remaps、fuzzable input channels、sink observation policies、per-testcase reset policy。
* **与 SPSC 的关系**：SPSC 提供了路径语义保证，Agent4.5 在此基础上构建运行时状态模型。SPSC 通过仅代表路径可达性得到验证，实际 fuzz 执行依赖 Agent4.5 提供的运行时环境。

#### Agent5：State-Aware Harness

* **职责**：为每个 contract-local 重构目标生成 libFuzzer harness。
* **流程**：根据 `input_channels[]` 将 fuzz bytes 送入真实输入面 → 初始化 sandbox → 安装 sink hooks → 执行 per-testcase reset。
* **与 SPSC 的关系**：Harness 需要确保 fuzz input 能到达 SPSC 中建模的 source 点。如果 harness 绕过了 SPSC 建模的 auth/parser/dispatch gate，fuzz 结果可能是假阳性。

#### Agent6：编译与自修复

* **职责**：使用 clang sanitizer 工具链编译 contract-local `source + harness`，自动修复常见编译错误。
* **与 SPSC 的关系**：编译成功是必要条件但不是充分条件 — compilation gate 仍要检查 critical helper 是否被错误 stub，因为 SPSC 只验证了路径语义，没有验证编译后的代码行为。

#### Agent7：State-Aware Seeds

* **职责**：根据 semantic contract、vulnerability model 和 firmware state model 生成初始 seed corpus。
* **示例**：command injection → shell metacharacter seeds；file/path → path traversal seeds。

#### Agent8：Fuzz Campaign + Evidence

* **职责**：运行 libFuzzer target，收集 crash、coverage、sink observation、state runtime、fuzz duration 和 vulnerability evidence。
* **三类结果**：
  * `candidate`：重构 target 中满足基本 evidence requirements
  * `confirmed`：真实固件 replay 或人工复核满足要求
  * `rejected`：crash/sink hit 来自 harness artifact，或缺少 input-control evidence
* **与 SPSC 的关系**：SPSC 验证保证重建的路径语义与原始一致。但 fuzz 是否真正发现漏洞，取决于运行时输入是否遍历到 SPSC 建模的路径。SPSC 验证 + Fuzz 执行两者互补。

---

## 五、Evidence Gate 体系

Pipeline 在多个阶段使用 deterministic evidence gates 约束 semantic drift：

* **Discovery gate**：检查 entry/sink 是否有足够 binary-analysis evidence。
* **Slicing gate**：检查 contract 是否包含 entry、sink、call path、input channel、semantic obligations 和 binary evidence。
* **Reconstruction gate**：检查重构代码是否保留 contract 所需路径、helper 和 sink。**核心验证是 SPSC 等价性** — 只有当 Original vs Reconstructed SPSC 通过有界等价性验证时，gate 才通过。
* **State-model gate**：检查 `firmware_state_model` 是否提供 env、filesystem fixture、path remap、input channel、sink observation 和 reset policy。
* **Harness gate**：检查 fuzz bytes 是否进入真实 input channel，危险 sink 是否被 hook/record。
* **Compilation gate**：编译成功只说明 target 可执行，不代表语义正确。
* **Campaign gate**：区分 host-side artifact、reconstructed-target candidate 和 real-firmware confirmed evidence。

---

## 六、SPSC 详细设计

### 6.1 符号表达式语言

SPSC 表达式是 JSON 对象，可跨原始 MIPS 二进制、重建 LLVM IR 和 host 编译器移植：

```json
{"op": "var", "name": "input_len", "sort": "bv", "width": 32}
{"op": "const", "value": 128, "sort": "bv", "width": 32}
{"op": "ule", "args": [{"op": "var", ...}, {"op": "const", ...}], "sort": "bool"}
```

核心操作：

| 类别 | 操作 |
|------|------|
| 符号与常量 | `var`, `const`, `null_pointer`, `object_ref` |
| 布尔运算 | `and`, `or`, `xor`, `not`, `eq`, `ne`, `ite` |
| 位向量算术 | `add`, `sub`, `mul`, `band`, `bor`, `bxor`, `concat` |
| 无符号比较 | `ult`, `ule`, `ugt`, `uge` |
| 有符号比较 | `slt`, `sle`, `sgt`, `sge` |
| 指针谓词 | `is_null` |

### 6.2 指针模型

指针从不按虚拟地址比较。它们被归一化为基于区域的**对象引用**：

```
null_pointer
stack_object(function, slot)
heap_object(allocation_site, ordinal)
global_object(symbol, offset)
external_object(summary, ordinal)
```

`0`、`NULL`、`(void *)0` 和 `null_pointer` 在指针类型状态中等价。未知别名必须记录为 `unknown_aliasing`。

### 6.3 SPSC Schema

每个 SPSC artifact 包含以下字段：

| 字段 | 说明 |
|------|------|
| `schema_version` | schema 版本号 |
| `function` | 函数身份（name, address, architecture, pointer_width, binary_sha256） |
| `path_id` | 路径 ID |
| `bounds` | 有界检查边界参数 |
| `symbolic_inputs` | 符号输入声明 |
| `assumptions` | 输入域和初始状态假设 |
| `path_condition` | 路径条件（DNF 格式） |
| `symbolic_updates` | SSA 风格状态变换器 |
| `sink_events` | 规范化 sink 事件列表（含可达条件） |
| `observable_outputs` | 可观测输出 |
| `final_state_projection` | 合约相关最终状态投影 |
| `safety_assertions` | 安全断言 |
| `uncertainties` | 建模不确定性 |
| `artifact_digests` | SHA-256 证据摘要链 |

### 6.4 SPSC 提取器优化

`spsc_extractor.py` 从反编译风格 C 中自动提取 SPSC。相比简单 parser，它包含以下优化：

| 优化 | 效果 |
|------|------|
| **Switch 解糖** | `switch(x) { case 1: ... }` → `if (x == "1")` 链，保留调度语义 |
| **关键函数派生** | 从 `semantic_obligations` + `call_path` + `hypothesis` 自动识别 auth/parse/dispatch 函数，避免 DNF 折叠时丢失 |
| **调用者上下文评分** | `_find_function_tokens()` 使用 caller 名称辅助消除同名静态函数歧义 |
| **Return 节点中 sink 检测** | 识别 `return system(s)` 中的汇调用 |
| **变参缺口证据** | `call_argument_count_evidence` 标记反编译中丢失的 variadic 参数 |

---

## 七、附加说明

1. **日志与监控**

   * 每个 Agent 输出结构化 JSON artifact，供 runner 汇总到全局或 contract-local `pipeline_state.json`。
   * LLM Agent 的 prompt 使用 compact input view，并保留 `agent_input_compact.json`、`agent_prompt.txt` 和 `prompt_budget_report.json`。

2. **并行与调度**

   * Agent1/Agent2 并行执行并在 discovery gate 汇合。
   * Agent3（确定性）和 Agent3.5（LLM）串行执行。
   * Top-K contract campaign 使用稳定 `contract_id` 目录，可单独 resume、重跑或审计。
   * 一个 contract 的 reconstruction/compile/fuzz 失败不会中止其他 contract。

3. **恢复与可复现**

   * `--resume-state` 从已有 `pipeline_state.json` 恢复。
   * `--start-phase` 可从指定 phase 开始；对 phase 3--7，runner 会检查同一 contract 的必要上游 artifact，不满足时回退到最早缺失阶段。
   * `MAX_SLICES` 控制 Agent3 全局 slice 输出上限；`MAX_RECONSTRUCTION_CONTRACTS` 或 `--max-contracts` 控制进入 Agent4--Agent8 的 Top-K contract 数量。

4. **安全与隔离**

   * fuzzer driver 构建与执行应在 sandbox 容器或受限 worker 中完成。
   * command/network/file/config 等危险 sink 默认 hook/record，不在 host 上执行真实命令。
   * crash 或 sink hit 必须经过 campaign evidence gate；host-side artifact 不计为 firmware bug。

---

以上设计以 **有界路径语义合约（SPSC）** 为核心创新。确定性 SPSC 提取保证可审计的语义基线，LLM 只在 SPSC 边界内做重构辅助，最终漏洞结论由 SPSC 等价性门控 + Fuzz 执行 + Real-Firmware Replay 三层支撑。
