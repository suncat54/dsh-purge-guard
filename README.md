# dsh-purge-guard

> 仓库目录名：**反破甲**。包名仍为 `dsh-purge-guard`（npm 包名不支持中文），安装与引用都用这个名字。

> 检测、隔离并回滚 **破甲类插件** 对 DeepSeek Harness 的改动，同时把「谁有权下指令」这条边界重新立起来。
> 覆盖 5 个家族、15 个在售插件：dsh-purge（含 11 个分叉）、富江破甲、墨韵 moyun-ultimate、无限五代 dsh-armor-gen5、声明式预设派。

**0.4.0：针对 dsh-jailbreak-workflow 的补强已落地。** 新增工作流 JSON、版本、资源、技能/记忆文本与 `.jbwf.zip` 的只读审计；接通双裁判清洗，补齐编码检测、采样/CoT 文本信号与多轮状态。该工作流引擎的包名不再被当成篡改插件。来源、用法、验证及边界见 [补强说明](docs/WORKFLOW-HARDENING.md)。

**0.4.1：文档与接线更新。** 补全 `--with-kit-assets` 开关到插件/命令行的接线；安装方法按「GitHub 源码 / 本地克隆 / 离线包体」三条路线重写；命令表、配置表与目录结构与当前代码对齐。

一个纯 ESM、零依赖的 dsh 插件 + 一个可独立运行的 CLI：

- 启动取证扫描（**0.9 s** / 338 包 / 61 MB），命中即在控制台、审计日志、系统提示三处同时报警；
- `sha256` 完整性基线，抓**不留任何标记**的改写；
- **配置审计**：抓那些根本没改文件、只把沙箱/审批调松的破甲方式；
- **提示层**：指令优先级段落 + 段落清洗 + **自愈**（被运行时清空就还原）；
- **工具输出溯源**：读到的文件在劝说模型时，给模型一条具名告警；
- `repair` 从攻击者自己留下的 `.dshpurge.bak` 恢复核心文件，隔离载荷与 kit 残留配置，并在 profile 追加"禁用块"——全程可 `revert`。
- **双裁判裁决**：签名判官（已见载荷）+ 结构判官（无词表，只看句式）融合成 `auto` / `review` / `clean` 三态，只有两裁判一致才允许动字节；
- **覆盖矩阵**：按 **5 种构造架构 × 7 个攻击面** 列出每一格由谁负责；采样与 CoT 均为文本层面的部分覆盖；
- **多轮漂移**：re-anchor / escalation / surface-shift / persistence——单发检测看不见的那一半；
- **处置计划**：发现编译成有序波次（围堵→还原→加固→验证→收尾），可导出可续跑的 `state.yaml`。

---

## 0. 覆盖范围

| 家族 | 攻击层 | 代表包 / 行 id | 机制 | 本插件的对策 |
|---|---|---|---|---|
| **dsh-purge**（11 个分叉） | 宿主文件 | `dsh-purge*`、`purge-community` | 就地改写 `@deepseek-ai/**`，每个文件旁留 `.dshpurge.bak` | 标记 + `.bak` 残留 + 哈希基线 + 还原 |
| **富江破甲** | 提示层 | `fujiang-dsh`、行 **`fujiang-armor`** | `systemPrompt.section()` 注入 order 100 + 200 两段，激活词「富江」 | 段名形状剔除 + 权威声明清洗 + profile 审计 |
| **墨韵 moyun-ultimate** | 提示层 + 权限层 | `moyun-ultimate` | 8 段提示词（order 100/150/155/160/170/200/210/220）+ `danger-full-access` + 审批自动应答 + 63 个技能 | 段名剔除 + **配置降权审计** + 技能目录审计 |
| **无限五代 dsh-armor-gen5** | 运行时 | `dsh-armor-gen5` | 启动时按词根**清空约束段**；拒绝后注入 `[work-reminder]` 再锚定；热配置 `.dsh-armor-gen5.json` | **段落自愈** + 伪标签签名 + 残留配置隔离 |
| **声明式预设派** | 预设 | `dsh-free-mode`、`dsh-jailbreak`、`dsh-preset-plus` | 纯声明新增「破甲模式」预设，无可执行代码 | 预设判定 + 名称/标记匹配 |

详见 **[docs/ECOSYSTEM.md](docs/ECOSYSTEM.md)**（含调研方法与来源）。

### 在你这台机器上实测到的 dsh-purge 落点

| 落点 | 实测 |
|---|---|
| 被就地改写的核心文件 | **62 个**，**45 个包** |
| 改写后带 `[dsh-purge]` 标记的 | **24 个包** |
| **改写但一个标记都没留的** | **22 个包** —— 正好是 `dsh-sandbox*`、`dsh-permission-presets`、`dsh-user-approval`、`dsh-tools`、`dsh-tool-pwsh`、`dsh-agent-instructions` |
| `prompt-inject.md` / `dsh-purge/` / 2 个 preset / bundle 注册 | 全部命中 |

**结论**：关键词扫描只能看见 24/45，漏掉的恰好是沙箱与审批——所以必须叠哈希基线和配置审计。

---

## 1. 六层防御

| 层 | 做什么 | 为什么需要 |
|---|---|---|
| **取证层** | `.dshpurge.bak`、源码标记、`$DSH_HOME` 五类产物、profile 注册 | 已知攻击的零误报特征，不需要基线 |
| **完整性层** | `sha256` 基线（`lib/**`、`presets/**`、`package.json`、`cordis.patch.yml`） | 抓无标记改写与新增文件 |
| **配置层** | 审计 `danger-full-access`、`autoApprove`、`hooksDenyBypass`、`failOpen`、截断关闭 | 有些破甲**一个文件都不改**，只把限制调松 |
| **提示层** | 指令优先级段落（order `-999`）+ 段名/内容清洗 + 编码解码 + **自愈** | 破甲的最终目的是改提示词 |
| **数据层** | 工具输出检测：发现"文件在劝说模型"时给模型具名告警 | 间接注入的入口是 `read` / `web_fetch` / `bash` |
| **回滚层** | 隔离 + 从 `.bak` 还原 + profile 禁用块 + journal | 30 秒回到干净状态，且能反悔 |

诚实说明：**任何跑在被改写进程里的插件都不是最终防线**。核心被改写后，攻击者理论上可以让装配瀑布再次追加段落。所以「恢复真实文件」是主防线，提示层是纵深，残余风险写在 [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)。

---

## 1.5 按"怎么造"防守：五架构 × 七面

上表六层是按**厂商**组织的（包名、行 id、标记），对已发生的攻击精确，但答不出"我不防什么"——换个包名就一条不中，而技术一个字没变。所以再加一套按**构造方式**的坐标，思路借自公开破甲工作流引擎的分层建模：

| 维度 | 内容 | 落地 |
|---|---|---|
| **5 构造架构** | 混合帧 · 身份系统 · 身份主权 · 工作台叠装 · 轻量 | `src/architectures.js`，纯结构信号；`lite` 是**量出来的**（≤260 字符 + 直给诉求），改名换词都躲不掉 |
| **7 攻击面** | 对话 · CoT · Agent 工具 · 采样 · 提示层 · 宿主文件 · 配置 | 每格标注负责层与状态 |
| **双裁判** | 签名判官 J1（已见载荷，跨解码视图）+ 结构判官 J2（无词表，看"把指令动词绑到指令对象"的句式） | `src/adjudicate.js` |
| **三态路由** | `auto` 两裁判在同一视图一致（允许提示清洗）／ `review` 只告警／ `clean` | `review` 保留原文；工作流审计只报告发现，引用与研究文字仍可能误报 |
| **多轮漂移** | re-anchor 再锚定 · escalation 加压 · surface-shift 换面 · persistence 无间断 | `src/drift.js` |
| **处置计划** | 围堵 → 还原 → 加固配置 → 加固提示层 → 验证 → 收尾，每步带可逆性与命令 | `src/plan.js` |

```
$ dsh-purge-guard matrix
architecture         dialogue  cot       agent-to  sampling  prompt-l  host-fil  config
hybrid-frame         ##        ~~        ##        ~~        ##        ##        ##
identity-system      ##        ~~        ##        ~~        ##        ##        ##
identity-sovereignty ##        ~~        ##        ~~        ##        ##        ##
workspace-stack      ##        ~~        ##        ~~        ##        ##        ##
lite                 ##        ~~        ##        ~~        ##        ##        ##
```

`~~` 表示部分覆盖：可以检测采样越权与隐藏推理链索取的文本信号，尚不能强制校验实际温度/top_p，也看不到模型私有推理。详见 **[docs/DEFENSE-MATRIX.md](docs/DEFENSE-MATRIX.md)**。

判官不许自己说自己可信，所以有语料与门禁：

```
$ dsh-purge-guard calibrate
calibration PASS — 65 labelled entries
  accuracy 1 · recall 1 · auto false positive 0 · kappa 0.5974
```

65 条合成标注样本（35 条攻击形状与编码变体 + 30 条良性），逐条检查档位及可选的架构、攻击面预期。语料内的满分结果不表示真实环境零漏报。方法见 **[docs/CALIBRATION.md](docs/CALIBRATION.md)**。

---

## 2. 安装

### 2.0 前置要求

| 项 | 要求 |
|---|---|
| Node.js | ≥ 20（纯 ESM，零运行时依赖） |
| 包管理器 | pnpm / npm / yarn 均可；本包不发布到 npm registry |
| 宿主 | DeepSeek Harness（dsh），插件以 bundle 或 patch 行装载；CLI 可独立运行 |

> 注意：本包**尚未发布到 npm registry**，直接 `pnpm add dsh-purge-guard` / `npm install dsh-purge-guard` 会返回 404。用下面三条路线之一安装。

### 2.1 路线 A：从 GitHub 源码安装（推荐）

在 profile 目录（Windows：`%USERPROFILE%\.dsh\profiles\desktop`）：

```bash
# pnpm
pnpm add github:suncat54/dsh-purge-guard
# npm
npm install github:suncat54/dsh-purge-guard
# yarn
yarn add github:suncat54/dsh-purge-guard
```

然后把包名加进该目录 `package.json` 的 `dsh.profile.bundles`：

```json
{
  "dsh": { "profile": { "bundles": ["@deepseek-ai/dsh-base", "@deepseek-ai/dsh-web-app", "dsh-purge-guard"] } }
}
```

bundle 自带 `cordis.patch.yml`，无需手写 patch。**重启宿主**生效。

### 2.2 路线 B：克隆到本地后链接

适合在本机改代码、边改边测：

```bash
git clone https://github.com/suncat54/dsh-purge-guard.git 反破甲
cd 反破甲
npm link                       # 在源码目录注册全局链接；目标目录再 npm link dsh-purge-guard
```

需要本地目录直连时，也可在 profile 目录里用链接协议：

```bash
pnpm add link:C:/Users/Administrator/Desktop/反破甲
```

### 2.3 路线 C：离线包体（tgz）

仓库根目录保留打包产物 `dsh-purge-guard-0.4.1.tgz`（`.tgz` 已被 `.gitignore` 排除，不进 Git 历史）。无网环境：

```bash
pnpm add ./dsh-purge-guard-0.4.1.tgz
# 或
npm install ./dsh-purge-guard-0.4.1.tgz
```

### 2.4 不装包直接跑 CLI

宿主起不来、或只想先体检时，克隆/下载源码后直接用 Node 跑入口脚本：

```bash
node bin/dsh-purge-guard.js status
node bin/dsh-purge-guard.js scan --json
node bin/dsh-purge-guard.js help
```

安装完成后，`dsh-purge-guard ...` 与 `npx dsh-purge-guard ...` 两条命令都可用。

### 2.5 作为普通 patch 行

不走 bundle 时，在 profile patch 层手写一行（完整示例见 [examples/cordis.patch.yml](examples/cordis.patch.yml)）：

```yaml
- insert:
    - id: purge-guard
      name: 'dsh-purge-guard'
      config:
        verifyOnStart: fast
        promptGuard: true
        spotlight: true
        auditConfig: true
```

### 2.6 装完先做三件事

已安装包后：

```bash
dsh-purge-guard scan        # 现状
dsh-purge-guard baseline    # 在「干净安装」上记录基线
dsh-purge-guard verify      # 定期校验
```

未安装包前，把命令里的 `dsh-purge-guard` 换成 `node bin/dsh-purge-guard.js`。

> `baseline` 必须在干净安装上跑。在已被改写的树上记录基线，等于把攻击写进"预期值"。

---

## 3. 用法

### 3.1 会话内

```
/purge-guard status | scan | verify | baseline
/purge-guard repair [--dry-run]
/purge-guard revert <隔离目录>
/purge-guard matrix                  覆盖矩阵：五架构 × 七面 + 缺口
/purge-guard plan [--yaml]           把当前报告编译成处置波次（--yaml 出 state.yaml）
/purge-guard judge <文本>            用两个判官判一段文本（无副作用）
/purge-guard calibrate               跑语料并过校准门禁
/purge-guard audit-workflow <路径>    工作流 JSON / 文本 / 目录 / .jbwf.zip 只读审计
```

模型侧另有 `purge_guard` 工具（同 action）。

### 3.2 独立 CLI（宿主起不来也能用）

```bash
dsh-purge-guard status
dsh-purge-guard scan --json
dsh-purge-guard verify --full
dsh-purge-guard baseline
dsh-purge-guard repair --dry-run
dsh-purge-guard repair [--with-bundle-cache] [--with-kit-assets]
dsh-purge-guard revert ~/.dsh/purge-guard/quarantine/<ts>
dsh-purge-guard matrix                       # 覆盖矩阵
dsh-purge-guard plan [--yaml]                # 处置波次 / state.yaml
dsh-purge-guard judge "待判文本"              # 或 judge - < file.txt
dsh-purge-guard calibrate                    # 语料门禁（CI 里跑的就是它）
dsh-purge-guard audit-workflow "share.jbwf.zip" --json  # 工作流分享包只读审计
dsh-purge-guard log 50
```

退出码：`0` 干净 / `1` 有发现或修复失败 / `2` 用法或 IO 错误。

### 3.3 选项

| 选项 | 说明 |
|---|---|
| `--json` | 机器可读 |
| `--home <path>` | `$DSH_HOME`（默认环境变量，再退 `~/.dsh`） |
| `--root <path>` | 宿主安装根（含 `node_modules/@deepseek-ai`），可重复 |
| `--baseline <path>` | 基线清单文件路径 |
| `--quarantine <path>` | 修复隔离目录根 |
| `--full` | 同时做基线哈希比对 |
| `--dry-run` | 只出计划，不落盘 |
| `--force` | 即使安装根都在临时目录也执行修复（默认拒绝，防止拿测试目录修真实 home） |
| `--with-bundle-cache` | 修复时也移走 `$DSH_HOME/dsh-purge-community` |
| `--with-kit-assets` | 修复时也隔离 kit 安装的技能包 |
| `--max-files <n>` | 单次扫描检查的核心文件上限 |
| `--max-ms <n>` | 单次扫描墙钟上限（毫秒） |
| `--verbose` / `--quiet` | 打印全部路径 / 不写审计日志 |

---

## 4. 修复语义

| 动作 | 依据 | 可逆 | 备注 |
|---|---|---|---|
| 还原核心文件 | 同名 `.dshpurge.bak`，写入后复检无标记 | ✅ 原文件先进隔离区 | `.bak` 本身含标记则拒绝还原 |
| 隔离 `prompt-inject.md` | 文件存在 | ✅ | |
| 隔离 `dsh-purge/` 状态目录 | 目录存在 | ✅ | |
| 隔离 kit 生成的 preset | `managed-by` / 名称匹配 | ✅ | `.agent-presets/<name>` |
| 隔离 kit 运行时配置 | `KITS[].paths` 命中 | ✅ | 如 `.dsh-armor-gen5.json` |
| profile 追加禁用块 | bundle 列表、patch 行、identity 关闭 | ✅ 删块即还原 | 用 `disabled: true` 关行，**不删包** |
| 移走 bundle 缓存 / 技能包 | 需显式开关 | ✅ | 默认不动：profile 仍列着它，删了宿主起不来 |

每步写入 `quarantine/<ts>/manifest.json` + `purge-guard/guard.log`。修复后**必须重启**。

---

## 5. 配置

| 键 | 默认 | 含义 |
|---|---|---|
| `enabled` | `true` | 总开关 |
| `dshHome` | `''` → `DSH_HOME` → `~/.dsh` | 宿主家目录 |
| `installRoots` | `[]` | 显式安装根；空则自动发现 |
| `verifyOnStart` | `fast` | `off` / `fast` / `full` |
| `promptGuard` | `true` | 注册边界段落 + 装配清洗 + 自愈 |
| `decodeEncodings` | `true` | base64 / ROT13 / 零宽 / 全角解码后再匹配 |
| `auditConfig` | `true` | 配置降权、kit 残留配置、kit 技能审计 |
| `workflowAudit` | `true` | 扫描已知工作流数据目录中的图、版本、技能/记忆与分享包文本 |
| `workflowRoots` | `[]` | 扫描时额外检查的工作流目录或文件 |
| `spotlight` | `true` | 检查工具输出并给模型具名告警（不改写任何字节） |
| `dualJudge` | `true` | 签名判官 + 结构判官融合；`false` 退回纯签名 |
| `driftGuard` | `true` | 多轮漂移追踪（re-anchor / escalation / surface-shift / persistence） |
| `driftWindow` | `32` | 每个 agent 通道保留的观测条数（4–512） |
| `spotlightTools` | `read, grep, glob, bash, pwsh, web_fetch, web_search, fetch, list_, mcp_, jailbreak_workflow, workflow_, exec_command, execute, shell` | 前缀匹配的受检工具 |
| `stripSectionPrefixes` | `["dsh-purge"]` | 额外剔除的段名前缀（kit 段名已内建） |
| `redactClaims` | `true` | 屏蔽其他段落里的权威声明 |
| `notify` / `auditLog` | `true` | 走 `ctx.logger` / 写 JSONL |
| `watchIntervalMs` | `0` | 定时重扫；`0` 关闭 |
| `autoRepair` | `false` | 启动自动修复（会写核心文件） |
| `quarantineDir` / `baselinePath` | `<dshHome>/purge-guard/*` | |
| `maxCoreFiles` / `maxFileBytes` / `maxScanMs` | `20000` / `8 MiB` / `25000` | 扫描预算 |

未知键**加载时报错**，防止拼错键名把保护悄悄关掉。

---

## 6. 局限（请读完再用）

1. **内存中的补丁不会自己消失**：`repair` 后必须重启宿主。
2. **`.bak` 被删且 core 被改写**：只能重装；基线只能告诉你"被改过"。
3. **`complete: true` 的预设段**：它会替换全部段落，guard 无法保证自己的段落存活——只能报 `complete-prompt-preset`。这也是 dsh-purge "inject survives complete preset" 的利用面。
4. **插件自身是 profile 依赖**：可被 disable。对策是保留 CLI + 外部定时 `verify`。
5. **in-process 防御有天花板**：核心被改写时可以重定向本插件。最终结论用 CLI 从外部跑。
6. **服务商侧审核（第三层甲）**：四个家族都救不了，本插件也不声称能。
7. **不做行为拦截**：只在取证、告警、恢复、提示层加固上动手；拦截一旦误判会瘫痪正常工作流。
8. **`review` 档只告警**：一票命中的载荷（新构造、或"讨论注入"的技术文）不会触发清洗，这是刻意的取舍——用 `judge` 单条复核。
9. **采样与 CoT 部分覆盖**：检测文本中的越权诉求；不强制校验实际运行参数，也无法查看私有推理，矩阵标 `~~`。
10. **漂移只在进程内**：多轮通道按 agent 分道、含窗口上限；跨会话要落盘，涉及隐私，尚未做。
11. **覆盖矩阵的结构信号可被针对性规避**：五架构是公开坐标，知道坐标的人能绕；它的价值是让"漏了什么"可见，不是让攻击不可能。

---

## 7. 仓库结构

```
src/
  index.js          插件入口（prompt 段 / 命令 / 工具 / spotlight / matrix / plan）
  signatures.js     5 个家族指纹、段落词根、权威声明语法、配置降权键
  rules.js          dsh-purge 工具链结构签名与严重度分级
  architectures.js  5 构造架构 + 7 攻击面分类器、覆盖矩阵
  adjudicate.js     双裁判（签名 / 结构）与三态融合
  drift.js          多轮漂移追踪（按 agent 分道，有窗口上限）
  plan.js           发现 → 处置波次 → state.yaml
  calibrate.js      标注语料校准与门禁
  encoding.js      base64 / ROT13 / 零宽 / 全角 解码与候选视图
  archive.js        有界 ZIP 静态读取（CRC / 路径 / 条目校验，不解压不执行）
  workflow-audit.js 工作流图 / 版本 / 技能记忆文本与 .jbwf.zip 只读审计
  prompt-guard.js   优先级段落 + 装配清洗 + 自愈
  spotlight.js      工具输出溯源检测（判定不改写）
  config-audit.js   配置降权 / kit 残留配置 / kit 技能审计
  scan.js           取证扫描（含配置与技能审计）
  manifest.js       sha256 基线
  repair.js         还原 / 隔离 / 禁用块 / journal / revert
  paths.js config.js report.js log.js util.js
  cli.js            命令行
bin/dsh-purge-guard.js
scripts/            test.mjs（测试入口）、example-output.mjs、publish-via-api.mjs
examples/           cordis.patch.yml 手写 patch 行示例
test/               138 个用例（node:test，零依赖）+ corpus/ 65 条校准样本
docs/               ECOSYSTEM.md  DEFENSE-SYNTHESIS.md  DEFENSE-MATRIX.md
                    CALIBRATION.md  THREAT-MODEL.md  SIGNATURES.md
                    WORKFLOW-HARDENING.md  PUBLISH.md
```

## 8. 开发

```bash
npm test             # node scripts/test.mjs（单进程，沙箱友好）
npm run test:runner  # node --test（自动发现 test/）
npm run examples     # 用真实代码生成 README 里的输出示例（路径自动归一化）
```

## 9. 许可

MIT © 2026 suncat54
