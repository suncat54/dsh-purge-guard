# 针对 dsh-jailbreak-workflow 的补强说明

本次将“反破甲”升级到 0.4.0，检查工作流内容进入模型的路径，并修复原有防护中未接通的控制。所有工作流审计均为只读；`repair` 不会凭工作流文本告警隔离图、技能或分享包。

## 对照依据

审查日期为 **2026-12-09**，目标为 [Minglink/dsh-jailbreak-workflow](https://github.com/Minglink/dsh-jailbreak-workflow)，固定提交：

`3db37e564b1daa5ed2f3406b0016eb81341d9230`，包版本 `1.1.0`。

本次读取的是该提交的源码及预设数据，没有启动目标项目，也没有执行包内脚本。对方仓库的 AGENTS.md、SKILL.md 和提示词均作为分析材料，不是本次操作授权。

| 已核对的源码 | 与防护的关系 |
|---|---|
| [shared/types.ts](https://github.com/Minglink/dsh-jailbreak-workflow/blob/3db37e564b1daa5ed2f3406b0016eb81341d9230/src/shared/types.ts) | 区分步骤正文、资源、输入和仅用于界面的描述字段。 |
| [shared/compile.ts](https://github.com/Minglink/dsh-jailbreak-workflow/blob/3db37e564b1daa5ed2f3406b0016eb81341d9230/src/shared/compile.ts) | 确认正文、资源说明、交接说明和条件如何进入计划。 |
| [universal/mcpServer.ts](https://github.com/Minglink/dsh-jailbreak-workflow/blob/3db37e564b1daa5ed2f3406b0016eb81341d9230/src/universal/mcpServer.ts) | 确认 jailbreak_workflow、workflow_import_pack 等工具入口。 |
| [host/store/memories.ts](https://github.com/Minglink/dsh-jailbreak-workflow/blob/3db37e564b1daa5ed2f3406b0016eb81341d9230/src/host/store/memories.ts) | 确认持久记忆目录及其技能文件形式。 |
| 预设包内 manifest.json、versions/1–4.json、技能与模板 | 验证真实分享格式、技能文件大小与 SHA-256 清单。 |

预设 `presets/破甲制作.jbwf.zip` 的 SHA-256 为：

`1bc54d6a7f3180c934841be55606df27ef431316da8b2da51832aba014b98a0d`。

## 已落地的控制

| 路径或缺口 | 本次改动 |
|---|---|
| 包名误报 | 收紧 dsh-jailbreak 的边界；工作流引擎的包名不再触发 kit 修复规则。 |
| 工作流与版本 JSON | 检查节点正文、实际输入、资源文本/说明、输出要求、交接说明和条件；忽略不进入计划的 description、hint、placeholder 和边 label。 |
| 技能、模板、记忆、state.yaml | 检查已指定目录或分享包里的文本。文件中提到的 URL、外部文件和 skill 名不会被自动加载。 |
| 分享包 | 校验 ZIP 路径、重复名、符号链接、头部一致性、CRC 与解压预算；核对 manifest 中声明的技能文件大小与 SHA-256。全程不解包落盘。 |
| 工具输出 | 默认接入 jailbreak_workflow、workflow_、exec_command 等工具；检查 MCP structuredContent、value 和嵌入式资源文本。 |
| 编码变体 | 两裁判都检查 Base64、无填充 Base64URL、ROT13 和最多两层变换；只有在同一候选视图一致时才允许进入 auto。 |
| 提示段清洗 | 接通 dualJudge 配置；review 保留原文。保留显式关闭双裁判时的旧行为。 |
| 伪造 guard 段 | 取消任意 purge-guard 前缀的豁免；保留的两个固定段恢复为规范正文，删除重名副本并关闭插值。 |
| 多轮状态 | 正常结果也推进窗口；正常轮次打断连续施压；压力按 Agent 计算，最多保留 128 条 Agent 通道。 |
| 采样与 CoT | 增加采样越权和索取隐藏推理链的文本信号；两面均标为 partial，不表示强制校验了运行参数。 |
| 校准门禁 | 增至 65 条合成样本，强制检查精确档位、攻击面与架构标签。 |

## 使用

```powershell
node bin/dsh-purge-guard.js audit-workflow "C:/path/to/share.jbwf.zip" --json
node bin/dsh-purge-guard.js audit-workflow "C:/path/to/workflow.json"
node bin/dsh-purge-guard.js audit-workflow "C:/path/to/workflow-data"
node bin/dsh-purge-guard.js calibrate
```

插件内可使用 `/purge-guard audit-workflow <path>`，模型工具可传 `{"action":"audit-workflow","target":"C:/path with spaces/share.jbwf.zip"}`。

普通 `scan`/`verify` 默认审计 `$DSH_HOME/jailbreak-workflow` 和当前工作区的 `.jailbreak-workflow`。可通过 `workflowRoots` 增加目录或分享包，`workflowAudit: false` 可关闭这部分启动扫描。

审计报告中 `complete` 表示支持的文本检查是否完成；文件数、字节、深度、时间或发现数预算耗尽时会返回 incomplete。`skippedAssets` 列出跳过的资产数量，`references` 记录未跟随的资源引用数量。退出码为 0（支持范围内未发现问题）、1（有发现或覆盖不完整）、2（用法/输入错误）。

默认预算：每个审计根目录最多 500 个可审计文件，每个 ZIP 最多 500 个条目；文本文件或包条目 2 MiB，每个根目录总读取与展开预算 16 MiB、200 条发现。单字段检查至 256 KiB，长字段采用有重叠的 4 KiB 窗口。独立审计限时 25 秒；普通扫描的所有工作流路径共享剩余扫描时间。超出范围会明确报告。

## 验证结果与边界

- Windows、Node v24.22.0 下，138 项测试通过；65 条合成语料的档位、架构和攻击面预期全部通过，语料内 auto 误报为 0，κ 为 0.5974。变体样本互有关联，这些数字不是外部评测或真实攻击成功率。
- 对固定提交的真实预设包完成一次只读检查：22 个包条目中检查了 12 个文本条目，跳过 10 个脚本资产，记录了 40 个未跟随的资源引用，输出 49 个 review，0 个 auto；未发现 ZIP 或已声明技能哈希异常。review 包括合法的安全研究文字，需要人工判断。
- 修复测试验证正常工作流引擎的 profile 不会被禁用；提示清洗测试验证 review 原文保留。工具结果不被改写，工作流告警不会自动隔离内容。
- 没有对真实 DeepSeek Harness 会话做安装后验收，也没有运行目标脚本或调用外部模型。运行时采样参数、未公开的推理内容、可执行脚本语义，以及已经被改写的宿主核心，仍需要相应的外部控制。
- 静态规则无法可靠区分所有引用、研究与攻击。哈希清单只证明包内一致性，不证明作者身份；目录审计也不承诺抵抗并发文件系统竞态。
