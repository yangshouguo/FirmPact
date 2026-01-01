# 发现候选裁决包(按固件组织)

目录按固件组织:

    <固件>/
      export_for_ai/        完整 IDA 导出(闸门 B:可达性 / 交叉引用)
      target_binary/<名称>  原始固件二进制(闸门 B:插件 .so / 反汇编)
      contracts/<cid>/      闸门 A 崩溃侧证据 + adjudication.md

顶层文件:

    adjudication_form.xlsx          裁决填写表,每个候选一行(从这里开始)
    adjudication_candidates.csv     同样的行,CSV 格式(机器可读,裁决列留空)
    score_adjudication.py           对回填后的 CSV 计算 RQ3/RQ4
    README.md / README_CN.md        英文版 / 本中文版

不提供 fuzz harness 可执行文件;如需复现,用 `integration_source.c` +
`fuzzer_driver.c` 重新编译(复现命令见 meta.json 的 replay_command)。

## 快速开始
1. 打开 `adjudication_form.xlsx` 的 **Adjudication** 页(130 行)。灰色列是自动填好的
   证据(只读),只填**黄色**列。
2. 每一行打开 `<固件>/contracts/<cid>/adjudication.md`(已预填闸门 A),闸门 B 用
   `<固件>/export_for_ai/` 与 `target_binary/` 判断。
3. 把该页另存为 `adjudication_candidates.csv`(列名不变),或直接回传 xlsx。

## 双闸门确认方法论
候选必须**同时通过两道闸门**才算确认的固件漏洞。

**闸门 A - 缺陷存在**(崩溃侧,入包即满足):
 1. sanitizer 崩溃可复现;
 2. 首个固件栈帧落在重构源码(`crash_site`),而非 harness;
 3. 该行与原始 `export_for_ai/decompile/<addr>.c` 逐行一致(忠实性);
 4. 根因明确(分配大小与拷贝/格式串/命令串不匹配)。
 (少数 memory_crash 行未能自动解析 `crash_site`,请到 stderr_tail.txt 中人工定位。)

**闸门 B - 可达且可控**(固件侧,人工完成):
 - **B1 可达性**:是否存在从网络输入到该入口函数的真实调用链?查看
   `function_index.txt` 的 Called-by;若为 `none`,再查 `pointers.txt` 中是否有函数指针 /
   动态符号表槽位,以及是否有分发器(dlsym / 插件钩子,如 lighttpd 的
   `plugins_call_handle_*`)能到达它。
 - **B2 可控性**:触发所需的关键参数是攻击者可推导的,还是固定常量?追踪真实调用点的
   实参表达式(`callsite_evidence/`、插件 `.so`);注意调用方一侧的整数下溢造成触发值。

裁决矩阵:A 且 B1 且 B2 -> confirmed;A 且 B1 且 非B2 -> false_positive(参数不可控);
A 且 非B1 -> non_vuln(真实但不可达);非A -> 丢弃。

## 裁决人需填写的列(xlsx 中为黄色,CSV 中同名)
- **verdict**:confirmed | false_positive | non_vuln
- **B1_reachable / B2_controlled**:yes | no | unclear
- **fp_cause**(仅 false_positive):contract_scope | host_model | other
- **cve_id**(仅 confirmed):对应公开 CVE;0-day 留空
- **finding_class**(仅 confirmed):command_injection / path_traversal /
  stack_overflow / memory_corruption / format_string / ssrf
- reviewer、notes:自由文本

## 裁决完成之后
`python3 score_adjudication.py adjudication_candidates.csv` -> 计算 RQ3(ACR/FPR、
假阳原因分布)与 RQ4(确认发现数、类别分布、CVE 状态)。不会自动填写任何裁决,
数字只来自 verdict 相关列。

## 重新生成
`export_adjudication_package.py` 会清空并重建整个目录(包括 xlsx)。重导之后用
`make_adjudication_form.py <本目录>` 重新生成表格(需要 openpyxl)。
不要在已经含有裁决结果的包上重新运行导出。
