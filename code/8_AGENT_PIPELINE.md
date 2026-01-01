# 8-Agent FirmFuzz 管道系统

## 完整管道流程

```
Agent1 (入口点识别) + Agent2 (危险函数识别)
       ↓
Agent3 (调用图切片 + semantic contract)
       ↓
Agent4 (反编译和依赖解析)
       ↓
Agent4.5 (环境/文件系统 state model)
       ↓
Agent5 (state-aware Fuzzer 驱动生成)
       ↓
Agent6 (编译和错误修复)
       ↓
Agent7 (state-aware 种子生成器) + Agent8 (Fuzzer 运行和监控)
```

## 各Agent详细功能

### Agent1: 协议入口点识别
- **功能**: 识别二进制中的协议入口点（recv, read, getenv等调用者）
- **输出**: 入口点函数列表

### Agent2: 危险函数识别
- **功能**: 识别危险函数（strcpy, memcpy, system等）
- **输出**: 危险函数列表

### Agent3: 调用图切片
- **功能**: 生成从入口点到危险函数的调用图切片
- **输出**: 切片路径列表

### Agent4: 反编译和依赖解析
- **功能**: 反编译切片，解析依赖关系，生成可编译的C代码
- **输出**: 反编译的C源代码

### Agent4.5: 环境/文件系统状态建模
- **功能**: 从重构代码和 semantic contract 中合成 `firmware_state_model`
- **输出**:
  - firmware_state_model.json
  - state_model_report.md
- **模型字段**:
  - environment_variables: CGI/HTTP/envp 变量及默认值
  - filesystem_fixtures: 固件路径、host sandbox 路径、状态角色
  - path_remaps: `/var`, `/etc`, `/tmp` 等固件路径到 host 路径的映射
  - input_channels: stdin/env/file/socket 等 fuzzable 输入通道
  - sink_observation: `system/popen/exec*` 等 sink 的 hook/record 策略
  - reset_policy: 每个 testcase 前需要恢复或清理的状态

### Agent5: Fuzzer驱动程序生成
- **功能**: 为每个反编译模块生成 libFuzzer 驱动程序，并根据 `firmware_state_model` 初始化环境变量、sandbox 文件和 sink hook
- **输出**: Fuzzer驱动程序源代码

### Agent6: 编译和错误修复
- **功能**: 使用clang编译fuzzer驱动程序，自动修复编译错误
- **输出**: 可执行的fuzzer二进制文件

### Agent7: 种子生成器
- **功能**: 基于切片、危险函数元数据和 `firmware_state_model` 生成高质量测试种子
- **种子类型**:
  - 空输入（b""）
  - 长字符串（b"A" * 64）
  - 格式化字符串（b"%p%p%p%p"）
  - 空字节（b"\x00" * 8）
  - 环境变量 JSON 种子
  - 文件 fixture 种子
  - 命令注入 sink 种子
- **输出**: 种子文件 + seed_manifest.json

### Agent8: Fuzzer运行和监控
- **功能**: 运行fuzzer，暴露 `FIRMFUZZ_STATE_MODEL`，监控崩溃发现，收集结果
- **输出**:
  - crash_report.json（崩溃报告）
  - coverage_summary.json（覆盖率摘要）
  - state_runtime_report.json（运行时状态模型摘要）
  - 崩溃样本文件

## 数据流示例（DAP-2555 httpd）

```
输入: DAP-2555 httpd二进制文件 (458个函数)
↓
Agent1: 识别8个协议入口点
↓
Agent2: 识别12个危险函数
↓
Agent3: 生成16个切片路径
↓
Agent4: 反编译16个切片，生成C代码
↓
Agent4.5: 为 campaign-eligible target 生成 state model
↓
Agent5: 生成16个 state-aware libFuzzer驱动程序
↓
Agent6: 编译16个fuzzer二进制文件
↓
Agent7: 生成64个测试种子（每个切片4个种子）
↓
Agent8: 运行fuzzing，发现16个SIGSEGV崩溃
```

## 输出文件结构

```
fuzz_outputs/
├── httpd/
│   ├── slice_0001.c           # 反编译的C源代码
│   ├── firmware_state_model.json
│   ├── state_model_report.md
│   ├── slice_0001_fuzzer.c    # libFuzzer驱动程序
│   ├── slice_0001_fuzzer      # 编译后的二进制
│   ├── seeds/
│   │   ├── slice_0001_seed_1_20260505_213518.bin
│   │   ├── slice_0001_seed_2_20260505_213518.bin
│   │   └── ...
│   ├── crashes/
│   │   ├── crash_slice_0001_seed_3_20260505_213518.bin_20260505_213518.bin
│   │   └── ...
│   ├── seed_manifest_20260505_213518.json
│   ├── crash_report_20260505_213518.json
│   ├── state_runtime_report.json
│   └── coverage_summary_20260505_213518.json
```

## 性能指标

| 指标 | DAP-2555 httpd | AP500 httpd |
|------|----------------|-------------|
| 函数数量 | 458 | 2177 |
| 执行时间 | 7分钟 | 13分钟（失败） |
| 生成的Fuzzers | 16 | 0 |
| 生成的种子 | 64 | 0 |
| 发现的崩溃 | 16 | 0 |
| 入口点 | 8 | 未知 |
| 危险函数 | 12 | 未知 |

## 使用方式

```bash
# 运行完整8-agent管道
python main.py <target_binary> --stop 8

# 运行到特定agent
python main.py <target_binary> --stop 6  # 只运行到Agent6（编译）

# 查看帮助
python main.py --help
```

## 配置选项

在 `proj.conf` 中可配置：
- 每个agent的最大步骤数
- 超时设置
- LLM模型选择
- 输出目录
- 调试模式
