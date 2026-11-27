# TODO: 反编译结果中函数参数不完整导致的数据流链断裂

## 1. Definition

反编译器恢复出的 C 调用表达式不一定包含 binary 在调用点实际传递的全部参数。常见原因包括：

- 被调用函数的 prototype 缺失或推断错误；
- variadic function/wrapper 只能恢复出固定参数，寄存器或 stack 中的变参被遗漏；
- calling convention、寄存器参数、stack argument 或 pointer width 推断错误；
- tail call、thunk、inline assembly、跨过程优化导致调用边界不清晰；
- decompiler 将数据保存在临时变量中，却未恢复为 call argument；
- 间接调用的函数类型不完整，导致参数被错误裁剪。

因此，下面两个命题不能等价：

```text
decompiled call expression 中没有显示 source-derived argument
≠
binary callsite 没有传递 source-derived argument
```

这一问题会在 reconstruction 中产生特殊的 semantic drift：

```text
binary:
  fuzz-controlled source
    → ABI argument registers/stack
    → variadic formatting wrapper
    → formatted command
    → system()

decompiled C:
  format string
    → wrapper(format)       # source-derived varargs 消失
    → system()

reconstructed C:
  wrapper(format)           # 忠实复制了不完整的 decompile syntax
    → undefined varargs read / constant-like command / invalid execution
```

此时 reconstruction 可能仍通过函数、call edge、literal、label 和 Clang syntax 等浅层检查，但并不满足漏洞路径要求的 `source_reaches_sink_argument=true`。

本质上，这是 **callsite ABI evidence 与 decompiled C call expression 不一致**。在该不一致被消解前，decompiled C 不能作为参数数据流的权威证据，也不能声明 `source_to_sink_complete=true` 或 `campaign_eligible=true`。


### Example

以当前目标路径为例：

```text
ssdpcgi_main
  → lxmldbc_system
  → system
```

反编译结果中，`ssdpcgi_main` 从 process env 读取攻击者可控字段：

```c
char *st = getenv("HTTP_ST");
char *remote_addr = getenv("REMOTE_ADDR");
char *remote_port = getenv("REMOTE_PORT");
char *server_id = getenv("SERVER_ID");
```

随后选择一个包含多个 `%s` conversion 的 format：

```c
v6 = "%s ssdpall %s:%s %s &";
goto LABEL_17;

LABEL_17:
    lxmldbc_system(v6);
    return 0;
```

wrapper 的恢复结果为：

```c
int lxmldbc_system(char *format, ...)
{
    char command[1028];
    va_list ap;

    va_start(ap, format);
    vsnprintf(command, 0x400u, format, ap);
    va_end(ap);
    return system(command);
}
```

这里存在明显矛盾：

- format 中有 4 个 `%s`；
- wrapper 确实从 variadic argument list 中消费参数；
- caller 的 decompiled call 却只显示固定参数 `v6`；
- caller 附近存在 4 个 source-derived 字符串；
- vulnerability evidence 声称这些字符串进入最终 shell command。

如果 reconstruction 原样生成 `lxmldbc_system(v6)`，`vsnprintf()` 将读取不存在的变参。这既不能忠实表示 original binary 的命令构造，也可能引入 reconstruction-only undefined behavior。即使 fuzzing 产生 crash，该 crash 也更可能是 reconstruction artifact。

合理的候选恢复可能是：

```c
lxmldbc_system(
    "%s ssdpall %s:%s %s &",
    st,
    remote_addr,
    remote_port,
    server_id
);
```

但不能只根据变量数量或名称猜测。必须由调用点汇编或 normalized IR 证明：call 前相应 argument registers/stack slots 的值确实来自这些 source-derived variables，且顺序与 format conversions 一致。

未确认前，该 case 应标记：

```json
{
  "callsite_abi_status": "decompile_arguments_incomplete",
  "format_conversion_count": 4,
  "decompiled_variadic_argument_count": 0,
  "source_to_sink_status": "unresolved_pending_abi_confirmation",
  "campaign_eligible": false
}
```


## 2. Solutions: Vulnerable evidence in semantic and assemble text confirmation

解决方案使用两类互补证据：

1. semantic vulnerability evidence 提出“哪些 input 应影响哪个 sink argument”的待验证命题；
2. assembly/normalized IR evidence 确认 binary 在调用点真实传递了哪些值。

LLM 可以根据两类证据 reconstruction，但不能自行决定证据是否充分。最终状态由 runner 的 deterministic gate 计算。

### 2.1 Semantic vulnerability evidence

在 Agent4 input 中增加紧凑的 `reconstruction_semantic_evidence`，仅包含当前 target path 所需信息：

```json
{
  "sources": [
    {"id": "HTTP_ST", "kind": "env", "expected_role": "format_argument"},
    {"id": "REMOTE_ADDR", "kind": "env", "expected_role": "format_argument"},
    {"id": "REMOTE_PORT", "kind": "env", "expected_role": "format_argument"},
    {"id": "SERVER_ID", "kind": "env", "expected_role": "format_argument"}
  ],
  "sink": {
    "wrapper": "lxmldbc_system",
    "effective_sink": "system",
    "argument_index": 0,
    "expected_expression": "vsnprintf(format, varargs)"
  },
  "required_influence": [
    "HTTP_ST -> command",
    "REMOTE_ADDR -> command",
    "REMOTE_PORT -> command",
    "SERVER_ID -> command"
  ],
  "callsite_hypotheses": [
    {
      "caller": "ssdpcgi_main",
      "callee": "lxmldbc_system",
      "status": "requires_abi_confirmation",
      "reason": "format conversions exceed visible variadic arguments"
    }
  ]
}
```

该 evidence 是 obligation，不是事实声明。它指明不能丢失的 source、最终需要验证的 sink argument，以及需要收集 binary evidence 的 callsite。LLM 自然语言中的 `positive_evidence` 不得直接转换为 `source_to_sink_complete=true`。

### 2.2 Deterministic suspicious-callsite detection

runner 在 Agent4 调用前扫描 path functions 和 wrappers，识别：

```text
callee is variadic
AND wrapper consumes va_list / calls vprintf-family
AND format is known or bounded
AND conversion_count(format) > visible_variadic_argument_count(callsite)
```

format parser 至少应正确处理：

- `%%` 不消费 argument；
- positional arguments，例如 `%2$s`；
- width/precision 的 `*` 会额外消费 argument；
- length modifiers，例如 `%llx`、`%zu`；
- dynamic format 无法确定时标为 `conversion_count=unknown`。

检测结果示例：

```json
{
  "callsite": "ssdpcgi_main:0x...",
  "callee": "lxmldbc_system",
  "format": "%s ssdpall %s:%s %s &",
  "format_conversion_count": 4,
  "visible_variadic_argument_count": 0,
  "callsite_abi_suspicion": "missing_variadic_arguments"
}
```

该检测只负责发现冲突，不能机械补参数。

### 2.3 Assembly/IR confirmation

对 suspicious callsite 收集 bounded assembly window，范围覆盖：

- call/jal/jalr 指令及 delay slot；
- argument registers 的最后定义；
- stack arguments 的 store 和 stack pointer adjustment；
- format pointer 的定义；
- reaching definitions 所需的有限前驱 basic blocks。

对 MIPS O32 至少跟踪：

```text
$a0-$a3     前四个 argument words
stack       其余 argument words
$t* / $s*   到 argument registers 的 reaching definitions
jal / jalr  call target
delay slot  可能发生的参数赋值或状态更新
```

确认算法不依赖变量名，而是在 normalized IR/SSA 中建立：

```text
logical source
  → load/global/env-return value
  → register/stack reaching definition
  → call argument slot
  → va_list consumption
  → formatted output buffer
  → system argument
```

建议生成 canonical callsite record：

```json
{
  "caller": "ssdpcgi_main",
  "callee": "lxmldbc_system",
  "call_address": "0x...",
  "calling_convention": "mips_o32",
  "arguments": [
    {"slot": 0, "location": "$a0", "expression": "format_literal"},
    {"slot": 1, "location": "$a1", "expression": "env.HTTP_ST"},
    {"slot": 2, "location": "$a2", "expression": "env.REMOTE_ADDR"},
    {"slot": 3, "location": "$a3", "expression": "env.REMOTE_PORT"},
    {"slot": 4, "location": "stack+16", "expression": "env.SERVER_ID"}
  ],
  "confidence": "high",
  "evidence_refs": ["disassembly:...", "ssa:..."]
}
```

实际 architecture/calling convention 不同时必须采用对应 ABI，不能硬编码 MIPS O32。证据置信度分级：

- `high`：call argument slot 的 SSA reaching definition 可追溯到明确 source；
- `medium`：寄存器/stack 定义明确，但跨函数 source identity 依赖 summary；
- `low`：仅根据 format 数量、变量邻近性或 decompiler 命名推断；
- `unresolved`：argument definition 被 indirect call、alias 或缺失 binary evidence 阻断。

只有 `high`，或经差分执行补强的 `medium` evidence，才允许自动 reconstruction。

### 2.4 Agent4 reconstruction rules

Agent4 收到 callsite ABI evidence 后：

- 保留原始 path control flow、labels、error/cleanup state；
- 按 canonical argument slots 恢复完整调用；
- 不得仅根据 format placeholder 数量猜变量；
- 不得用常量、空字符串或 fake-success stub 填缺失 argument；
- evidence 不充分时可保留 debug reconstruction，但必须报告 semantic gap；
- unresolved case 不得自报 `source_to_sink_complete=true`。

新增输出：

```json
{
  "reconstruction_fidelity": {
    "callsite_abi_preserved": false,
    "format_argument_parity": "unresolved",
    "source_reaches_sink_argument": false,
    "violations": [
      "varargs_dataflow_unresolved:ssdpcgi_main->lxmldbc_system"
    ]
  }
}
```

runner 的 deterministic validation 必须覆盖 LLM 自评。

### 2.5 Reconstruction evidence gate

对每个 contract-relevant variadic callsite，gate 检查：

1. reconstructed callee prototype 是否与 binary ABI evidence 兼容；
2. visible argument count 是否满足已确认的 argument slots；
3. reconstructed arguments 是否保持 source identity 和顺序；
4. format conversions 与 argument types/count 是否兼容；
5. wrapper formatted buffer 是否流入 effective sink argument；
6. sink reachability 与 source-to-sink influence 是否分别成立；
7. reconstruction 是否新引入 missing-varargs UB。

hard violations：

```text
missing_confirmed_call_argument:<callsite>:<slot>
call_argument_source_mismatch:<callsite>:<slot>
format_argument_parity_failed:<callsite>
varargs_dataflow_unresolved:<callsite>
reconstruction_missing_varargs_ub:<callsite>
source_does_not_reach_effective_sink_argument:<sink>
```

状态转换：

```text
confirmed ABI evidence + reconstruction parity pass
  → source_to_sink_complete=true
  → 可继续评估 campaign eligibility

suspicion exists + ABI evidence unresolved
  → fidelity=semantic_gap_target
  → campaign_eligible=false

confirmed ABI evidence + reconstruction mismatch
  → reconstruction gate hard fail
  → feedback Agent4 定点修复

binary confirms no source-derived arguments
  → vulnerability hypothesis rejected
  → 不得修改 reconstruction 来制造 dataflow
```

### 2.6 Dynamic confirmation as secondary evidence

static SSA 无法完全消解 alias 或 indirect dataflow 时，可增加 bounded dynamic confirmation：

- 在 original binary emulator 中给 logical sources 分配可区分 token；
- 在 wrapper callsite 和 effective sink 记录 argument bytes；
- 比较 token 是否进入 variadic slots 和最终 command；
- 使用至少两组不同 token，避免把固定 literal 误判为 source influence；
- 记录 path condition 和 firmware state，确保执行同一 contract path。

动态证据用于补强 static evidence，不替代 ABI 合法性检查。仅观察到 sink 被调用，不足以证明 source 到达 sink argument。

### 2.7 Minimal implementation plan

按最小风险顺序实施：

1. Agent4 input projection 加入 compact `reconstruction_semantic_evidence`；
2. 实现 variadic wrapper 与 format/visible-argument mismatch detector；
3. 为 suspicious callsite 收集 bounded disassembly/IR evidence；
4. 更新 Agent4 prompt，禁止 unresolved varargs case 声明完整 dataflow；
5. reconstruction gate 增加 callsite ABI、format parity 和 source influence checks；
6. gate 失败时复用现有 Agent4 定点 repair loop；
7. static evidence 不充分时再启用 bounded dynamic confirmation。

最小回归输入：

```c
/* decompile input */
fmt = "%s:%s";
wrapper(fmt);

/* wrapper */
int wrapper(const char *fmt, ...) {
    char buf[128];
    /* va_list formatting */
    return system(buf);
}
```

测试覆盖：

- assembly 确认两个 source-derived arguments：Agent4 恢复完整 call，gate pass；
- assembly 只确认一个 argument：gate 报 argument parity failure；
- assembly evidence 缺失：保持 unresolved，不得 campaign eligible；
- Agent4 仍只输出 `wrapper(fmt)`：hard fail 并定点 repair；
- format dynamic/unknown：不得根据 placeholder 猜参数；
- direct non-variadic call：不受该专项 gate 误伤。

### 2.8 Acceptance criteria

- decompile C 缺失参数时能稳定识别 `callsite_abi_suspicion`；
- Agent4 input 包含 bounded、可审计的 assembly/IR argument evidence；
- Agent4 不再仅复制不完整 call expression；
- deterministic gate 能区分 `sink_reachable` 与 `source_reaches_sink_argument`；
- unresolved case 不进入 fuzz campaign；
- 已确认参数链在 reconstruction 中保持 source identity、顺序、类型和 sink influence；
- fuzzing 不再因缺失 variadic arguments 产生 reconstruction-only UB。



# TODO: Two-Layer Semantic Contract 与 Bounded Semantic Equivalence

## 1. 目标与结论

当前 `semantic_contract` 主要描述 entry、sink、call path、required call edges、input channel 和粗粒度的 `preserve/model/safely_stub` obligation。它适合约束“哪些路径组件必须存在”，但不能单独证明 reconstruction 前后单个函数的行为一致。

后续应将 contract 拆成两层：

```text
Entry-to-Sink Semantic Contract
  ├── 约束 path topology、input channel、sink 和跨函数 dataflow
  └── 引用 path 上每个关键函数的 Symbolic Path Semantic Contract

Symbolic Path Semantic Contract（SPSC）
  ├── path condition
  ├── symbolic state transformer
  ├── call/sink/effect trace
  ├── observable final state
  └── safety assertions
```

该方案不声称证明一般 C 函数的完全等价。它证明的是：在明确的输入域、初始状态假设、外部调用 summary 和执行边界内，original binary path 与 reconstructed path 具有 **bounded observational semantic equivalence**。

预期最终状态：

- LLM 只负责 reconstruction 和解释 counterexample，不负责声明等价。
- Original contract 必须以 binary/normalized IR evidence 为权威，decompile C 只用于辅助命名。
- Runner 通过 SMT、差分执行和 deterministic checks 计算 equivalence status。
- `campaign_eligible=true` 必须要求所有 contract-relevant symbolic path obligations 已验证。

---

## 2. 为什么现有 Semantic Contract 不充分

现有 contract 可以证明或检查：

- entry 和 sink 是否存在；
- selected call path 和 required call edges 是否保留；
- critical path function 是否被 stub；
- input channel 与 sink 类型是否匹配；
- 部分 label、callsite、literal 和 source-to-sink influence 是否保留。

但它没有完整表达：

- branch predicate；
- 路径上的变量定义与使用关系；
- pointer/alias、buffer length、signedness 和 pointer width；
- return value 和 error code 的条件关系；
- global、heap、resource、filesystem、network 和 config state 的变化；
- external call 的参数关系与调用顺序；
- cleanup/error path 的最终状态；
- undefined behavior 和 unresolved dependency 对结论的影响。

例如，下面两个函数保留了相同 callsites、literals 和 cleanup label，但语义不同：

```c
/* original */
void *session_obj = NULL;
if (parse_failed)
    goto cleanup;
session_obj = sobj_new();
cleanup:
if (session_obj)
    sobj_del(session_obj);
```

```c
/* incorrect reconstruction */
void *session_obj;
if (parse_failed)
    goto cleanup;
session_obj = sobj_new();
cleanup:
if (session_obj)
    sobj_del(session_obj);
```

只有描述路径状态转换的 contract 才能确定性区分两者。

---

## 3. 两层 Contract 设计

### 3.1 Entry-to-Sink Semantic Contract

保留现有 contract 的职责，并扩展为对 SPSC 的索引：

```json
{
  "contract_id": "contract_xxx",
  "entry": {"name": "pigwidgeoncgi_main", "address": "0x40c670"},
  "sink": {"name": "system", "address": "0x435148"},
  "call_path": ["pigwidgeoncgi_main", "lxmldbc_system", "system"],
  "required_call_edges": [],
  "input_channel": {"kind": "environment"},
  "semantic_obligations": [],
  "symbolic_path_contract_refs": [
    "symbolic_contracts/pigwidgeoncgi_main/path_001.json",
    "symbolic_contracts/lxmldbc_system/path_001.json"
  ],
  "quality": {
    "campaign_eligible": false,
    "bounded_semantic_equivalence": "pending"
  }
}
```

这一层回答：

- fuzz input 从哪里进入；
- 应经过哪些函数和跨函数边；
- 哪个 sink 及哪个 argument 是漏洞相关 observable；
- 哪些 path functions 必须具有 verified SPSC；
- state model 和 harness seed ABI 应绑定到哪些 logical inputs。

### 3.2 Symbolic Path Semantic Contract

每个 contract-relevant function 的每条目标执行路径生成一个 SPSC：

```json
{
  "schema_version": 1,
  "function": {
    "name": "pigwidgeoncgi_main",
    "address": "0x40c670",
    "binary_sha256": "...",
    "architecture": "mips32",
    "pointer_width": 32
  },
  "path_id": "path_error_LABEL_10_LABEL_48",
  "bounds": {
    "max_steps": 4096,
    "loop_unroll": 8,
    "max_string_length": 4096,
    "max_heap_objects": 32
  },
  "symbolic_inputs": [],
  "initial_state": [],
  "assumptions": [],
  "path_condition": [],
  "symbolic_updates": [],
  "call_events": [],
  "sink_events": [],
  "cleanup_events": [],
  "observable_outputs": {},
  "final_state_projection": {},
  "safety_assertions": [],
  "external_summaries": [],
  "uncertainties": [],
  "evidence": {
    "binary_function": "...",
    "disassembly": "...",
    "decompile": "...",
    "normalized_ir": "..."
  }
}
```

SPSC 中不得只保存 branch constraints。最小有效内容必须包括：

1. `path_condition`：哪些 symbolic input/state 能进入该路径；
2. `symbolic_updates`：路径对 SSA state 的转换；
3. `observable_outputs`：return、output buffer、sink argument；
4. `final_state_projection`：contract-relevant globals、heap/resource state；
5. `call/sink/cleanup events`：副作用及其条件和顺序；
6. `safety_assertions`：初始化、bounds、resource validity 等必须成立的性质。

---

## 4. 形式化语义模型

### 4.1 Bounded Function Transition System

将一个函数在执行 bound `B` 内建模为 transition system：

\[
M = \langle \Sigma, I, \delta, Obs, B \rangle
\]

其中：

- \(\Sigma\)：程序状态，包含寄存器、stack、抽象内存、globals、resource state；
- \(I\)：logical symbolic inputs；
- \(\delta\)：normalized IR 指令定义的状态转移；
- \(Obs\)：contract-relevant observable projection；
- \(B\)：最大 steps、loop unroll、memory/string/object bounds。

对 selected path \(\pi\)，symbolic execution 产生：

\[
C_\pi = \langle A, PC_\pi, F_\pi, E_\pi, O_\pi, Safe_\pi \rangle
\]

- \(A(I, \Sigma_0)\)：初始状态和 input domain assumptions；
- \(PC_\pi(I, \Sigma_0)\)：进入并完成路径 \(\pi\) 的 path condition；
- \(F_\pi(I, \Sigma_0)\)：路径结束后的 symbolic state transformer；
- \(E_\pi(I, \Sigma_0)\)：canonical side-effect event trace；
- \(O_\pi(I, \Sigma_0)\)：return、sink argument、selected state projection；
- \(Safe_\pi(I, \Sigma_0)\)：初始化、bounds 和 resource assertions。

所有整数和 pointer 默认使用明确宽度的 bit-vector。MIPS32 pointer 和 reconstructed x86-64 pointer 不直接按宿主地址比较，而是映射为 canonical symbolic object reference：

```text
null
stack_object(function, slot)
heap_object(allocation_site, ordinal)
global_object(symbol, offset)
external_object(summary, ordinal)
```

### 4.2 Event Trace Abstraction

原始和 reconstructed function 的 instruction trace 不要求相同。定义 abstraction function \(\alpha\)，将底层事件映射为 canonical contract event：

```text
call(callee_id, normalized_args)
sink(vulnerability_class, sink_id, normalized_args)
global_write(symbol, offset, value)
resource_create(kind, object_id)
resource_release(kind, object_id)
file_effect(operation, normalized_path)
network_effect(operation, normalized_endpoint)
return(value)
```

logging、debug counters 等明确标记为 non-observable 的事件允许被 \(\alpha\) 消除。Auth、parser、dispatch、sink 和 cleanup/resource events 不允许消除。

事件等价定义为：

\[
\alpha(E_o) = \alpha(E_r)
\]

如果允许无关事件插入，则使用保序投影等价，而不是源代码 call count 相等。

### 4.3 Bounded Path Semantic Equivalence

对 original path \(\pi_o\) 和 reconstructed path \(\pi_r\)，在 assumptions \(A\) 和 bound \(B\) 下定义：

#### Path-domain equivalence

\[
A \Rightarrow (PC_o \leftrightarrow PC_r)
\]

这同时保证：

- original 可达的输入不会在 reconstruction 中丢失；
- reconstruction 不会新增不属于 original path 的输入区域。

如果某个 campaign 只要求 preservation，不要求排除新增行为，可以使用较弱条件 \(PC_o \Rightarrow PC_r\)，但这种结果只能标记为 `bounded_path_preserved`，不能标记为 `bounded_path_equivalent`。

#### Observable equivalence

\[
A \land PC_o \land PC_r \Rightarrow O_o = O_r
\]

`O` 至少包括：

- return/error code；
- sink identity 和漏洞相关 arguments；
- output buffer 及有效长度；
- selected globals；
- resource lifecycle final state；
- firmware state model 声明为 observable 的 state delta。

#### State-transform equivalence

对 contract-relevant projection \(P\)：

\[
A \land PC_o \land PC_r \Rightarrow P(F_o) = P(F_r)
\]

不要求比较所有 stack padding 和宿主地址，只比较 contract 中声明的 live-out 和 side-effect state。

#### Effect-trace equivalence

\[
A \land PC_o \land PC_r \Rightarrow \alpha(E_o) = \alpha(E_r)
\]

#### Safety preservation

\[
A \land PC_o \land PC_r \Rightarrow Safe_r
\]

如果 original 本身存在 UB hypothesis，应将该行为显式建模为 original observable/violation，而不能用 reconstruction 中新增的 host UB 代替。

### 4.4 单一反例公式

Runner 构造 mismatch formula：

\[
\begin{aligned}
\Phi_{bad} = A \land (&(PC_o \oplus PC_r) \\
 &\lor (PC_o \land PC_r \land O_o \neq O_r) \\
 &\lor (PC_o \land PC_r \land P(F_o) \neq P(F_r)) \\
 &\lor (PC_o \land PC_r \land \alpha(E_o) \neq \alpha(E_r)) \\
 &\lor (PC_o \land PC_r \land \neg Safe_r))
\end{aligned}
\]

判定：

- `UNSAT`：在 assumptions 和 bounds 内 bounded path semantic equivalent；
- `SAT`：存在 concrete counterexample，semantic mismatch；
- `UNKNOWN/TIMEOUT`：证据不足，不得升级 campaign eligibility。

---

## 5. 有效性论证

### 5.1 定理

设：

1. original 和 reconstructed function 都被 soundly lifted 到统一 normalized IR；
2. symbolic execution 在 bound `B` 内完整展开 selected path；
3. external function summaries 对 contract observables 是 sound 的；
4. memory/object canonicalization 保留所有 alias 和 contract-relevant state；
5. SMT solver 对生成的 bit-vector/array formula 返回 `UNSAT`；

则 original path 与 reconstructed path 在 assumptions `A`、bound `B` 和 observable abstraction `Obs/α` 下 observationally equivalent。

### 5.2 证明纲要

反证。假设 SMT 返回 `UNSAT`，但存在输入和初始状态 \((i,s_0)\) 满足 `A`，使两个 path 在 bound `B` 内不等价。

不等价只可能属于以下情况之一：

1. 一侧 path 可达、另一侧不可达；此时 \(PC_o \oplus PC_r\) 为真；
2. 两侧都可达，但 return、sink argument 或 observable output 不同；此时 \(O_o \neq O_r\)；
3. contract-relevant final state 不同；此时 \(P(F_o) \neq P(F_r)\)；
4. canonical side-effect trace 不同；此时 \(\alpha(E_o) \neq \alpha(E_r)\)；
5. reconstruction 违反 initialization、bounds 或 resource assertion；此时 \(\neg Safe_r\)；

任一情况都会使 \(\Phi_{bad}\) 在 \((i,s_0)\) 下为真，从而 `SAT`，与 `UNSAT` 矛盾。因此在建模假设和 bound 内不存在 semantic mismatch。

### 5.3 `session_obj` 示例

Original error path：

```text
A: REQUEST_METHOD = null
session_obj' := null
cleanup_guard := session_obj' != null
sobj_del_called := false
return := -1
```

错误 reconstruction：

```text
A: REQUEST_METHOD = null
session_obj' := session_obj_initial
cleanup_guard := session_obj' != null
sobj_del_called := cleanup_guard
return := -1
```

Solver 可选择：

```text
session_obj_initial = heap_object(unknown, 1)
```

于是 original 的 `sobj_del_called=false`，reconstruction 为 `true`，`Φbad` 为 `SAT`。该 counterexample 精确说明缺失初始化，而不依赖文本匹配 `v6 = 0;`。

若 reconstruction 使用 `v6=NULL` 或 `(void *)0`，canonicalization 后均为 `null`，`Φbad` 不会因表示差异变为 `SAT`。

### 5.4 Source-to-Sink 示例

对 command injection path，observable 包含：

```text
sink_event = system(command)
command = symbolic expression over logical fuzz inputs
```

如果 reconstruction 将 `command` 改成常量，或遗漏 URL decode/metacharacter-preserving transform，则 `sink_arg_original != sink_arg_reconstructed`，solver 应产生具体 input counterexample。

### 5.5 有效性边界

该证明只在以下边界内成立：

- loop/recursion 不超过 contract bounds；
- string、heap object 和 symbolic memory 不超过声明容量；
- indirect call target 集合完整；
- external summaries 与真实 firmware 行为一致；
- concurrency、signals、timing 和未建模设备 I/O 不作为 observable；
- original binary lifting 没有遗漏 delay slot、sign extension、endianness 等 ISA semantics。

超出边界时必须输出 `unknown` 或 `unverified_obligations`，不能默认等价。

---

## 6. Pipeline 集成方案

### 6.1 Agent3 / Runner：确定目标路径

- Agent3 继续负责 binary-backed entry-to-sink path selection。
- Runner 为 selected path 生成稳定 `path_id`，包含 function address、branch edge sequence 和 contract ID。
- SPSC 只覆盖 contract-relevant path functions；off-path helper 不强制 symbolic equivalence。
- 对 error、cleanup、auth 和 parser exits 建立 `adjacent_required_paths`，避免只验证 happy path。

### 6.2 Reconstruction 前：Original SPSC Extraction

- 从 MIPS binary 或统一 IR 提取 function CFG、branch predicates、loads/stores 和 calls。
- 使用 decompile file 辅助恢复 symbol、global 和 callsite 名称，但不作为类型/宽度权威。
- 用 concrete seed 或 state assumptions 定位 target trace，再执行 concolic generalization 生成 symbolic path region。
- 对 unresolved external call 查找 summary；缺失 critical summary 时 contract 状态为 `unknown_dependency`。
- 生成 `symbolic_contracts/original/<function>/<path_id>.json` 和 solver formula artifact。

### 6.3 Agent4：Contract-guided Reconstruction

Agent4 输入增加 original SPSC summary：

- required branch predicates；
- symbolic live-ins/live-outs；
- required call/sink/cleanup events；
- pointer/object relationships；
- unresolved obligations；
- previous equivalence counterexample（repair mode）。

Agent4 不需要手写 SMT expression，也不能修改 original contract。它只根据 obligations 修复 generated source。

### 6.4 Reconstruction 后：Reconstructed SPSC Extraction

- 将 reconstructed source 编译为 LLVM bitcode 或统一 IR。
- 使用与 original 相同的 logical input/state symbols、external summaries 和 bounds。
- 从 reconstructed IR 提取对应 path contract。
- path correspondence 通过 entry、branch predicate signature、required events 和 sink identity 建立，不要求 label/basic-block 名称相同。

### 6.5 Equivalence Gate

新增 deterministic `symbolic_equivalence_gate`：

```json
{
  "status": "pass",
  "equivalence_status": "bounded_path_equivalent",
  "solver_result": "unsat",
  "original_contract": "...",
  "reconstructed_contract": "...",
  "bounds": {},
  "verified_obligations": [],
  "unverified_obligations": [],
  "counterexample": null,
  "solver_time_seconds": 1.7
}
```

状态定义：

- `bounded_path_equivalent`：双向 path domain、observable、state、effect、safety 全部通过；
- `bounded_path_preserved`：只证明 original domain 到 reconstructed domain 的单向 preservation；
- `semantic_mismatch`：solver 返回 counterexample；
- `unknown_dependency`：critical external summary 不完整；
- `solver_timeout`：求解超时；
- `unsupported_semantics`：IR/ISA/operation 尚未建模。

只有 `bounded_path_equivalent` 可以直接满足 reconstruction eligibility。`bounded_path_preserved` 需要额外 differential evidence，其他状态一律不能升级。

### 6.6 Agent4.5：绑定 Firmware State

Original SPSC 初始阶段允许 env/filesystem/global/session 为 symbolic state。Agent4.5 生成 `firmware_state_model` 后：

- 将 state fixtures 和 defaults 转换为 assumptions `A_state`；
- 验证 `A ∧ A_state ∧ PC_original` 可满足；
- 重新检查 state-constrained equivalence；
- 若 state model 使 target path 不可达，标记 `infeasible_state_model`；
- harness seed ABI 只负责 logical input bytes，不改变 SPSC state semantics。

### 6.7 Agent5/Agent8

- Agent5 根据 SPSC logical inputs 生成 seed ABI binding 和 path preflight。
- Harness 不应强制固定所有 branch variables；应保留 contract input region 内的变异空间。
- Agent8 将 solver counterexample 和 differential seed 加入 regression corpus。
- Fuzzer 离开所有 verified symbolic regions时，crash evidence 标记 `outside_verified_path_region`，不能自动归因于 firmware。

---

## 7. External Summary 与 Memory Model

### 7.1 Summary Library

优先为以下函数族提供共享 summary：

- `getenv/firmfuzz_getenv`；
- `read/fread/recv/usock_recv`；
- `strlen/memchr/strcpy/snprintf/vsnprintf`；
- `malloc/calloc/realloc/free`；
- `sobj_new/sobj_del/sobj_get_*`；
- auth/session/parser/config helpers；
- `system/popen/exec*`；
- `open/fopen/unlink/rename/stat`；
- `connect/sendto`；
- firmware state model APIs。

每个 summary 必须声明：

```text
preconditions
return relation
memory reads/writes
resource events
side-effect event
failure alternatives
soundness level
```

Agent4 reconstruction 和 original binary symbolic execution必须引用同一个 canonical summary ID。

### 7.2 Region-based Memory

避免直接比较 MIPS32 和 x86-64 concrete addresses。将 memory 分区为：

- input regions；
- stack objects；
- globals；
- heap allocation-site objects；
- filesystem/config abstract objects；
- opaque external objects。

比较 object identity、offset、value 和 lifetime，而不是 host address。

对未知 alias：

- 能保守合并则使用 may-alias relation；
- 无法 soundly 建模时标记 `unknown_aliasing`；
- 不允许假设 no-alias 以获得虚假的 `UNSAT`。

---

## 8. 性能与可扩展性优化

### P0：只求解 Contract-Relevant Slice

- 从 sink arguments、return、selected globals 和 resource events反向做 symbolic dependency slicing。
- 删除与 observables 无关的 SSA definitions 和 memory regions。
- logging/debug-only event 在 abstraction 前剔除。
- 只对 Agent3 selected path 和 adjacent mandatory paths 建 contract。

### P0：Canonicalization

- `0/NULL/(void *)0` → `null_pointer`；
- pointer carriers → canonical object reference；
- adjacent C literals → compiler-folded value；
- integer widths、sign/zero extension 显式化；
- commutative expression operand 排序；
- constant folding 和 dead symbolic state elimination；
- equivalent libc/firmware wrapper 调用映射到同一 summary ID。

### P0：Counterexample-guided Agent4 Repair

`SAT` 后不要只返回 `semantic_mismatch`，应生成最小 feedback：

```json
{
  "input_model": {},
  "initial_state_model": {},
  "first_divergent_event": {},
  "original_value": "...",
  "reconstructed_value": "...",
  "suspected_source_location": "..."
}
```

Agent4 只修复 first divergence，再重新构造完整 formula。最多使用现有 bounded repair budget。

### P1：Incremental SMT

- 对同一 function 的多条 path 复用 declarations、summaries 和 memory axioms；
- 使用 solver push/pop 只替换 path-specific conditions；
- 分层求解：path domain → sink argument → state/effect → safety；
- 前一层发现 `SAT` 后立即返回 counterexample；
- 为 formula、summary 和 binary/source digest 建 content-addressed cache。

### P1：Differential Execution Fast Path

- 先用 original/reconstructed differential execution 跑 deterministic corpus；
- 若发现 mismatch，直接生成 counterexample，不启动 SMT；
- differential 全通过不能替代 symbolic proof，但可作为 solver prioritization 和 regression evidence；
- 对 `solver_timeout` target，差分 evidence 可将状态从 `unknown` 提升为 `observational_candidate`，不能提升为 equivalent。

### P1：Path Portfolio

- target source-to-sink happy path；
- 每个 auth/parser gate 的 deny/error path；
- sink 前最后一个 failure path；
- sink 后 cleanup path；
- allocation failure path；
- length/boundary path。

默认不枚举整个函数所有 path。使用 coverage-aware selection，在预算内优先覆盖 contract-adjacent state transitions。

### P2：Selective Symbolic Execution

- 仅对 high/critical vulnerability contracts 默认启用 SMT；
- 简单 leaf wrapper 可使用 deterministic IR equivalence；
- 大型 parser 使用 taint-guided symbolic bytes 和 bounded string theory；
- loop-heavy function 先生成 loop summary，失败时再 bounded unroll；
- unsupported floating point、threading、signals、device MMIO 默认降级为 unknown。

### P2：Solver Portfolio

- QF_BV/QF_AUFBV 默认使用 Z3；
- string-heavy formula 可选 cvc5 string solver；
- 设置 per-path timeout 和 total contract budget；
- solver disagreement 或 unknown 不能按 pass 处理。

---

## 9. 分阶段实施 TODO

### Phase A — Contract Schema 与 Artifact

- [ ] 定义 `symbolic_path_contract.schema.json`。
- [ ] 扩展 entry-to-sink contract，增加 `symbolic_path_contract_refs`。
- [ ] 定义 canonical input、object、event、state projection ID。
- [ ] 为 artifact 增加 binary/source/IR/summary digest。
- [ ] 定义 equivalence status、bounds 和 uncertainty 字段。
- [ ] 保持旧 checkpoint 兼容：缺少 SPSC 时标记 `not_generated`，不能误判为 pass。

### Phase B — Original Binary Contract Extraction

- [ ] 选择统一 IR 后端，优先保证 MIPS32 delay-slot、endianness 和 pointer width 正确。
- [ ] 从 Agent3 path 构建 per-function target branch skeleton。
- [ ] 实现 concolic trace capture 和 symbolic generalization。
- [ ] 实现 SSA/path condition/state transformer 输出。
- [ ] 实现 call/sink/resource event abstraction。
- [ ] 建立第一批 critical external summaries。
- [ ] 对 unresolved indirect calls和 unknown aliases输出明确 uncertainty。

### Phase C — Reconstructed Contract Extraction

- [ ] 将 Agent4 source 编译为带 debug/source mapping 的 LLVM bitcode。
- [ ] 使用相同 logical inputs、object model、summaries 和 bounds。
- [ ] 实现 original/reconstructed path correspondence。
- [ ] 生成 reconstructed SPSC 和 normalized formula。
- [ ] 保留 source location 到 symbolic expression 的映射。

### Phase D — Equivalence Gate

- [ ] 构造 `Φbad`。
- [ ] 分层执行 path、observable、state、event、safety checks。
- [ ] 保存 SMT-LIB formula、solver log、model/counterexample。
- [ ] 将 `UNSAT/SAT/UNKNOWN` 映射为权威 gate status。
- [ ] campaign eligibility 不再依赖 LLM 自报 `control_flow_preserved=true`。
- [ ] 现有 Clang/label/call/literal checks 保留为快速前置检查和诊断，不再当作完整等价证明。

### Phase E — State Model Binding

- [ ] 将 firmware state model 转换为 symbolic assumptions。
- [ ] 检查 original target path 在 state assumptions 下可满足。
- [ ] 检查 state-constrained equivalence。
- [ ] 输出 missing fixture/env/global assumptions。
- [ ] 将 state mismatch反馈给 Agent4.5，而不是让 Agent4伪造 state。

### Phase F — Counterexample Feedback

- [ ] 将 first divergent event 映射回 reconstructed source line。
- [ ] 生成最小 Agent4 recovery hints。
- [ ] 对 counterexample 生成 deterministic regression seed/state fixture。
- [ ] 修复后重新运行完整 static + symbolic gate。
- [ ] violation fingerprint 不变时提前停止 repair。

### Phase G — Performance

- [ ] 实现 observable backward slicing。
- [ ] 实现 formula/summary/result cache。
- [ ] 实现 incremental solver context。
- [ ] 增加 per-path/per-contract time and memory budget。
- [ ] 输出 solver time、formula size、symbol count、memory region count 和 cache hit metrics。

---

## 10. 测试计划

### 10.1 语义等价正例

- [ ] `v6=0`、`v6=NULL`、`v6=(void *)0` 对 pointer state 等价。
- [ ] `goto cleanup` 与等价 structured cleanup 在 event/state projection 上相同。
- [ ] 相邻 C literal 与单一 concatenated literal 等价。
- [ ] 临时变量重命名和 SSA 重排不影响结果。
- [ ] 无关 logging call 的增加或删除不影响 abstract event trace。
- [ ] MIPS32 pointer 与 x86-64 canonical object reference 映射一致。

### 10.2 语义不等价反例

- [ ] 删除 error path 的 NULL 初始化，产生 cleanup counterexample。
- [ ] 删除 length check，产生 safety assertion counterexample。
- [ ] 改变 auth branch condition，产生 path-domain counterexample。
- [ ] 改变 signed/unsigned comparison，产生 boundary counterexample。
- [ ] 改变 sink argument encoding/escaping，产生 sink argument counterexample。
- [ ] 调换 state write 与 sink event 顺序，产生 event-trace counterexample。
- [ ] 漏掉 free/destroy guard，产生 resource-state counterexample。
- [ ] fake-success parser/auth stub，产生 return/state/dataflow counterexample。

### 10.3 Bound 与 Unknown

- [ ] loop 超过 unroll bound 时输出 `unverified_loop_bound`。
- [ ] unresolved indirect call 输出 `unknown_dependency`。
- [ ] unknown alias 不得被 solver 假设为 no-alias。
- [ ] solver timeout 输出 `solver_timeout`，campaign 不 eligible。
- [ ] state assumptions 使 path 不可达时输出 `infeasible_state_model`。
- [ ] original 本身含 UB hypothesis 时不得以 reconstructed host crash 证明等价。

### 10.4 当前 Contract 回归

- [ ] `contract_d0cb35d23b46`：检测 pointer/int lifting，NULL 表示差异不误报；constant sink argument 仍阻止 command-injection eligibility。
- [ ] `contract_d1bcd1361933`：`v6=NULL` 与 original `v6=0` 等价；source 不到达 sink argument仍单独拒绝 campaign。
- [ ] `contract_b30a7b018638`：相邻 captcha literal 等价；未初始化 `v10` 标记为 original UB/uninitialized hypothesis，不当作 fuzz input。
- [ ] `contract_5bebed112ce7`：`system` wrapper 的 command symbolic expression 和 hook 前 argument relation保持一致。
- [ ] `contract_0c3469a2524e`：fake-success/NULL-return parser summary能够将 pre-sink crash识别为 reconstruction mismatch。

---

## 11. 验收标准

第一阶段可接受实现必须满足：

1. 至少支持无递归、bounded loop、bit-vector、stack/global/heap object 和 direct calls；
2. 能生成 original/reconstructed SPSC artifact；
3. 能对 path domain、return、sink arguments、selected state 和 resource events构造 SMT mismatch query；
4. 对 `session_obj` 缺失初始化返回 `SAT` counterexample；
5. 对 `0/NULL/(void *)0` 返回 `UNSAT`；
6. `UNKNOWN/TIMEOUT` 不能被视为 pass；
7. 所有 equivalence result 可追溯到 binary/source/IR/summary digest；
8. Agent4 自评不能覆盖 deterministic result；
9. 每个 counterexample 都能保存为 regression input/state artifact；
10. 现有 path semantic contract、state model、seed ABI 和 hook evidence保持兼容。

建议验证命令在实现阶段扩展为：

```bash
PYTHONPATH=. pytest -q tests/test_symbolic_contracts.py
PYTHONPATH=. pytest -q tests/test_semantic_contracts.py
PYTHONPATH=. pytest -q
python3 -m py_compile pipeline_runner.py semantic_contracts.py
python3 pipeline_runner.py --validate
```

---

## 12. 非目标与安全原则

- 不证明无界的一般程序等价。
- 不要求 reconstructed CFG、labels 或临时变量与 decompile 文本相同。
- 不以 concrete differential tests 代替 symbolic proof。
- 不在缺失 external summary 时假设 helper 无副作用。
- 不因目标漏洞类型高危而放宽 equivalence gate。
- 不通过修改 contract、删除 observable 或缩小 assumptions 来隐藏 counterexample。
- 不把 reconstruction/harness 的 host crash 当作 original firmware behavior。
- 任何 `unknown` 都必须显式保留，并阻止自动 campaign eligibility。

最终原则：**Path semantic contract 决定要保留什么；Symbolic Path Semantic Contract 定义该路径如何计算；SMT/differential evidence 决定 reconstruction 是否在声明边界内语义等价。**
