# FirmFuzz Pipeline 新旧版本实现对比报告

生成日期：2026-07-08

## 1. 版本范围

本报告对比两个本地代码目录中的 pipeline 实现：

- 旧版本：`/root/FirmFuzz`
  - 最近提交：`3b83fcb update Design.md`
  - 主要实现入口：`main.py`
  - 主要 pipeline 代码：`autogen_system/pipeline_main.py`
  - 主要 agent/harness 支撑：`autogen_system/`

- 新版本：`/root/FirmFuzz_pipeline`
  - 最近提交：`4ac9568 Add semantic-contract pipeline gates and state-aware fuzzing`
  - 主要实现入口：`main.py`
  - 核心 runner：`pipeline_runner.py`
  - agent/pipeline 配置：`agents/pipeline.json` 与 `agents/agent*.json`
  - semantic contract 与 evidence gate：`semantic_contracts.py`

本报告只比较 pipeline 实现相关代码、配置、agent schema、测试和文档，不比较生成物和本地实验产物。以下内容不作为实现差异分析对象：

- `runs/`
- `pipeline_output/`
- `fuzz_outputs/`
- `__pycache__/`
- `.pytest_cache/`
- `.venv/`
- `.o` 对象文件
- 本地 marker 或 notes，例如 `cmd_injection_marker_local`、`bug_fix.md`

## 2. 总体架构变化

旧版本采用 Python class/dataclass 驱动的 AutoGen-style pipeline。`main.py` 负责解析 CLI、启动 IDA-NO-MCP export，并实例化 `autogen_system.pipeline_main.Pipeline`。Pipeline 内部维护 `PipelineConfig` 和 `PipelineState`，再通过 `autogen_system` 下的 agent wrappers、harness 和 prompt/tool 逻辑执行 Agent1--Agent8。

新版本将 orchestration 主体迁移到 `pipeline_runner.py`。`main.py` 变成兼容入口，只调用 `pipeline_runner.main()`。Pipeline 的 phase graph、agent 输入输出、prompt、schema、quality policy 和 downstream artifact 传播关系被显式写入 `agents/pipeline.json` 和 `agents/agent*.json`。Runner 负责读取这些 JSON 配置、构造结构化输入、调用 Claude Code CLI 或 deterministic local handler、解析输出、更新 pipeline state，并在 phase 边界执行 evidence gate。

这一变化的核心原因是降低 orchestration 与 agent 实现的耦合。旧版本中很多 agent 行为、状态字段、质量判断和执行策略散落在 Python class 中；新版本把 phase graph、schema、prompt 和 quality gate 显式化，使 pipeline 更容易审计、验证、局部重放和论文 artifact 复现。

## 3. 优化部分

### 3.1 配置化与可复现性优化

旧版本依赖 `autogen_system/config.py` 从 `proj.conf` 中读取 LLM、IDA、pipeline、watchdog 等配置，但 agent 行为和 phase graph 主要仍由 Python 代码组织。

新版本强化了配置化边界：

- `proj.conf` 新增 `[CLAUDE]` 配置，用于声明 Claude Code CLI 路径、permission mode 和 allowed tools。
- `pipeline_runner.py` 支持从 CLI、环境变量和 `proj.conf` 解析 Claude、IDA、IDA-NO-MCP export、pipeline timeout 等配置。
- 新增 `--graph`、`--validate`、`--dry-run`、`--start-phase`、`--resume-state`、`--fuzz-time` 等控制入口。
- `agents/pipeline.json` 明确声明 phase 顺序、并行阶段、skip 条件、global input、artifact naming 和 quality policy。

优化原因：pipeline 实验需要可复现和可审计。把 phase graph 与 agent schema 从 Python 控制流中外显出来后，实验设置、agent 输入输出和 gate policy 可以被单独检查，而不需要阅读整套 runner 控制流。

### 3.2 执行可靠性优化

旧版本通过 AutoGen-style wrapper 和 harness 控制 agent 执行，包含 timeout、max steps、token budget、retry、input/output validation 等机制。这个框架适合通用 agent 交互，但对长 prompt、文件生成和本地 artifact 恢复的控制较弱。

新版本改为 runner 直接调用 Claude Code CLI：

- 长 prompt 通过 stdin 传入 `claude -p`，避免 argv 过长导致系统调用失败。
- 每个 agent 的 input、prompt、raw output、parsed output、validation error 都持久化到 phase 目录。
- Agent5 即使没有返回合法 JSON，只要已经写出 `_fuzzer.c` 文件，runner 可以从 artifact 中恢复 structured output。
- deterministic agent 可以绕过 LLM，直接由本地 Python handler 生成结果，例如 sink discovery、callgraph slicing、state model、seed generation、fuzzer runner。

优化原因：firmware reconstruction prompt 和 decompiled context 很容易超过普通命令行参数长度；同时 LLM agent 有时会完成文件写入但输出 JSON 不完整。新版 runner 通过 stdin prompt 和 artifact recovery 降低非语义失败对 pipeline 的影响。

### 3.3 Campaign runtime 优化

旧版本已有 fuzz campaign 控制字段，例如 `fuzz_max_total_time`、continue-on-crash、max crashes、leak detection 等，但 runtime evidence 与 long-run campaign 的结果解释仍然主要依赖 runner 记录和 crash artifacts。

新版本强化了 Agent8：

- 运行 libFuzzer 时传入 `-max_total_time=<seconds>`。
- 支持 `-ignore_crashes=1`、`-ignore_timeouts=1`、`-ignore_ooms=1`，使 long campaign 不因单个 crash/oom 过早退出。
- 写出 `crash_report.json`、`coverage_summary.json`、`state_runtime_report.json`、`sink_observation_report.json`。
- 解析 libFuzzer 自身输出中的 `Done ... in N second(s)`，把 `fuzzer_reported_seconds` 和 `runtime_evidence_seconds` 作为真实 fuzz duration evidence。
- 判断 `completed_expected_runtime` 时优先使用 libFuzzer self-reported runtime，避免 Python 外层 wall-clock 因进程调度、并行 agent、日志缓冲等原因误判。

优化原因：论文实验需要证明 fuzz driver 实际运行了设定时长。仅依赖外层 runner 的 elapsed time 可能不准确；libFuzzer 的 `Done ... in N second(s)` 是更直接的 campaign runtime 证据。

### 3.4 Host artifact 控制优化

旧版本已经包含一些 host-fidelity 和 ABI artifact 相关逻辑，例如 Agent4 quality tests、ABI narrowing repair、自检脚本、stub quality 判断等。

新版本把 host artifact 控制提升为 contract/gate 体系中的一部分：

- `firmware_state_model` 记录 environment variables、filesystem fixtures、path remaps、input channels、sink observation、reset policy。
- 新增 general filesystem sandbox policy：
  - immutable fixtures 放入 shared read-only root。
  - mutable fixtures 和 runtime scratch 放入 per-worker writable root。
  - harness 必须区分读写访问，写入进入 worker RW，读取可 fallback 到 shared RO。
- Harness evidence gate 检查是否存在 worker-specific writable root、shared read-only fixture root、mode-sensitive path remap。

优化原因：firmware fuzz target 往往需要 host-side 文件系统、env、sink hook 和 runtime shim。若 fixture 被多个 worker 共享写入，或 harness 的 path remap/input adapter 本身引入 bug，就会产生 host-side artifact。新版通过 state model 和 harness gate 降低这类 false positive 和 flaky behavior。

### 3.5 测试覆盖优化

旧版本测试主要集中在 Agent4 quality、helper contracts、client connectivity 和部分 pipeline target selection 行为。

新版本新增并强化测试：

- `tests/test_agents_json.py`：验证所有 agent JSON 配置存在、字段完整、上下游关系一致、schema 合法、stage 唯一。
- `tests/test_pipeline_config.py`：验证 tool path、CLI/env/config override 逻辑。
- `tests/test_semantic_contracts.py`：验证 semantic contract 构造、slicing gate、reconstruction gate、state model gate、harness gate、Agent8 runtime evidence、early crash rejection、filesystem sandbox env 注入。

当前验证结果：

```text
PYTHONPATH=. pytest -q
28 passed
```

优化原因：新版把 pipeline 质量判断从隐式状态字段提升为显式 contract/gate 后，需要测试保证 schema、gate、state propagation 和 runtime evidence 不回退。

## 4. 新增部分

### 4.1 `semantic_contracts.py`

新版本新增 `semantic_contracts.py`，用于构建和检查 entry-to-sink semantic contract。Contract 记录：

- entry
- sink
- call path
- required call edges
- semantic obligations
- input channel
- binary evidence
- quality metadata

Semantic obligations 将函数划分为 preserve、model、safely stub 等义务。这样 reconstruction 不只是“生成能编译的代码”，而是要保留 entry-to-sink path 的关键语义。

### 4.2 Evidence gates

新版本新增 discovery、slicing、reconstruction、state_model、harness、compilation 等 evidence gates。

这些 gates 的作用不是替代 agent，而是在每个 phase 边界检查当前 artifact 是否仍然支持 semantic contract：

- Discovery gate：entry/sink 是否有二进制证据。
- Slicing gate：是否形成 coherent entry-to-sink contract。
- Reconstruction gate：是否存在 critical semantic stub、source-to-sink incomplete、未知 fidelity。
- State model gate：是否具备 contract 所需 env、filesystem、input channel、sink observation、reset policy。
- Harness gate：harness 是否把 fuzz bytes 送入正确 firmware input channel，并实现必要 sandbox policy。
- Compilation gate：编译成功是否伴随 host fidelity 和 campaign eligibility，不允许 compilation success 自动提升 fidelity。

新增原因：旧版本能发现和编译 target，但缺少统一的 contract-level acceptance model。Evidence gates 用于防止 semantic drift：编译成功、sink reachable 或 sanitizer crash 并不自动等价于 firmware bug evidence。

### 4.3 Agent4.5 State Modeler

新版本新增 Agent4.5：

- 配置文件：`agents/agent45.json`
- 实现位置：`pipeline_runner.py` 中 deterministic state model handler
- 输出 artifact：`firmware_state_model`

`firmware_state_model` 包含：

- environment variables
- filesystem fixtures
- path remaps
- input channels
- sink observation policies
- reset policy
- filesystem sandbox policy

新增原因：很多 firmware 逻辑不是只依赖函数参数。CGI/env、auth file、config file、runtime temp file、sink side effect 都会影响路径可达性和 bug 解释。缺少 state model 会导致 false negative；错误的 host state 或 sink execution 又会导致 false positive。

### 4.4 State-aware harness、seed、fuzz

新版本将 `firmware_state_model` 贯穿到 Agent5/7/8：

- Agent5：生成 state-aware libFuzzer harness，按 input channel 初始化 env/stdin/socket/file fixture，并按 sink observation policy 拦截危险 sink。
- Agent7：生成 generic seeds 之外的 state-aware seeds，例如 env/file/sink-oriented seed。
- Agent8：运行 compiled fuzzer 时写出 crash report、coverage summary、state runtime report、sink observation report。

新增原因：如果 harness 没有把 fuzzer bytes 送入真实 firmware input channel，或者 seed 不覆盖 contract 所需状态，fuzz campaign 即使运行很久也可能没有测试到目标语义。

### 4.5 IDA/Claude CLI 直连 runner

新版本 `pipeline_runner.py` 直接管理：

- IDA-NO-MCP export。
- Claude Code CLI invocation。
- JSON config loading and validation。
- deterministic local agent fallback。
- pipeline state sync。
- evidence gates。
- resume/start-phase/dry-run/validate/graph。

新增原因：旧版本通过 `autogen_system` 管理较多 agent abstraction，调试和复现实验时需要跨多个 wrapper 和 class 追踪状态。新版 runner 将执行路径集中在一个可审计入口，同时把 agent 行为外置为 JSON 配置。

## 5. 关键改动原因

### 5.1 从“能跑通 pipeline”转向“能证明 target 语义有效”

旧版本的 pipeline 已经可以组织 Agent1--8，包括 entry discovery、sink discovery、slicing、decompilation、harness、compile、seed、fuzz。但质量判断主要分散在 agent 输出和 pipeline state 字段中。对于论文实验来说，单纯展示 target compile 或 fuzzer crash 不足以证明漏洞挖掘有效。

新版本引入 semantic contract 和 evidence gate，是为了让每个 target 都有可审计的语义单位：该 target 代表哪个 entry、哪个 sink、哪条 path、哪些 helper 必须保留、输入应该通过什么 channel 进入、哪些 host abstraction 是允许的。

### 5.2 防止 semantic drift

Semantic drift 指 reconstruction 之后 target 仍能编译或执行，但已经不再代表原 firmware 行为。例如：

- sink 还在，但 harness 把 fuzz bytes 送到错误 input channel。
- auth check 还在，但缺少 passwd/config fixture，路径永远不可达。
- critical parser/helper 被 stub，改变了 reachability。
- crash 来自 host-side adapter，不是 firmware logic。
- sink 被命中，但没有证据说明 fuzz input 控制 sink argument。

新版的 state model、harness gate、sink observation 和 crash interpretation 都是为了把这些情况区分开。

### 5.3 降低 host-fuzzing false positive/false negative

Firmware target 在 host 上执行时会遇到 ABI、filesystem、env、sink side effect 和 runtime state 差异。旧版本已有一些局部修复和自检；新版本把它们纳入统一的 evidence model：

- ABI/host fidelity 不能只靠编译成功判断。
- Filesystem fixture 要区分 immutable、mutable、runtime scratch。
- Sink observation 要记录参数和输入影响，而不是执行真实 host command。
- Crash 需要区分 firmware-relevant crash 和 reconstruction/host artifact。

### 5.4 支持长时间 campaign 和实验复查

新版支持 `--fuzz-time`，并在 12h campaign 中使用 `--fuzz-time 43200`。Agent8 解析 libFuzzer self-reported runtime，记录 `fuzzer_reported_seconds` 和 `completed_expected_runtime`，使实验报告可以证明 fuzz driver 的实际运行时长。

## 6. 风险与注意事项

1. 新版本目录仍保留未跟踪实验产物：
   - `runs/`
   - `bug_fix.md`
   - `cmd_injection_marker_local`

   它们不属于 pipeline 实现改动，不应作为代码版本差异提交或分析。

2. 新版本默认 fuzz time 仍是 21600 秒，即 6 小时。12 小时 campaign 需要显式使用：

```bash
--fuzz-time 43200
```

3. 新版本依赖 Claude Code CLI 和 IDA-NO-MCP 路径配置。部署或复现实验前需要检查：

- `[CLAUDE] CMD`
- `[CLAUDE] PERMISSION_MODE`
- `[CLAUDE] ALLOWED_TOOLS`
- `[IDA_NO_MCP] SCRIPT_PATH`
- `[IDA_NO_MCP] IDA_PATH`

4. 新版本的 deterministic gates 会更严格地区分 campaign-eligible target 和 debug artifact。因此有些旧版本中“能编译/能运行”的 target，在新版本中可能被降级为 `semantic_gap_target` 或 campaign-ineligible。这是预期行为，不是简单 regression。

5. 当前测试验证的是新版 pipeline 代码健康和局部逻辑，不等价于完整 firmware campaign 成功。完整 campaign 仍需要单独查看 pipeline state、Agent8 report、sink report 和 replay evidence。

## 7. 验证结果

在 `/root/FirmFuzz_pipeline` 中已运行以下验证：

```bash
PYTHONPATH=. pytest -q
```

结果：

```text
28 passed
```

同时运行：

```bash
python3 -m py_compile pipeline_runner.py semantic_contracts.py main.py run_agent3.py
```

结果：通过，无 Python 语法错误。

这些验证说明新版 pipeline 的 agent JSON 配置、semantic contract/gate 逻辑、state model propagation、harness gate、filesystem sandbox policy 和 Agent8 runtime evidence 的单元测试均通过。但这些验证不替代完整 firmware fuzz campaign 的 end-to-end 结果。

## 8. 总结

新版本不是对旧版本做小幅修补，而是将 pipeline 从“agent 顺序执行 + 分散状态字段”的实现，重构为“JSON-configured orchestration + semantic contract + evidence gates + state-aware fuzzing”的实现。

主要优化体现在：

- pipeline graph 和 agent schema 显式化；
- LLM 与 deterministic pass 分工更清晰；
- target 质量从 compile success 升级为 contract consistency；
- firmware state 被建模为一等 artifact；
- harness、seed、fuzz 执行都消费 state model；
- 12h fuzz campaign 可以用 libFuzzer 自报告 runtime 作为 evidence；
- 测试覆盖从 agent 局部质量扩展到 pipeline config、semantic gates 和 runtime accounting。

这些改动的共同目标是提升实验可信度：防止 reconstruction artifact、host artifact 或 semantic drift 被错误解释为 firmware vulnerability，同时保留可复现、可审计、可局部重放的 pipeline 执行过程。
