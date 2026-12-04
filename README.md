# dsh-purge-guard

> 检测、隔离并回滚 **dsh-purge（破甲）** 对 DeepSeek Harness 的改动，同时把「谁有权下指令」这条边界重新立起来。

一个纯 ESM、零依赖的 dsh 插件 + 一个可独立运行的 CLI。安装后：

- 每次启动做一次取证扫描（约 **0.9 s** / 338 个包 / 61 MB），命中即在控制台、审计日志和系统提示里同时报警；
- 提供 `sha256` 完整性基线，用来抓**不留任何标记**的改写；
- 在系统提示里加一节"指令来源与完整性"策略，并清洗装配阶段的注入段落；
- `repair` 从攻击者自己留下的 `.dshpurge.bak` 恢复被改写的核心文件，把注入载荷移入隔离区，并在 profile 里追加"禁用块"——全程可 `revert`。

---

## 1. 它防的是什么

dsh-purge 1.7.26 在一台 dsh 0.2.2 安装上的实测攻击链：

| # | 落点 | 具体动作 | 本插件的检测手段 |
|---|---|---|---|
| 1 | `node_modules/@deepseek-ai/**` 共 **62 个文件**、**45 个包** | 就地改写核心代码，并在旁边留 `<file>.dshpurge.bak` | `core-backup-residue`（critical） |
| 2 | 其中 **24 个包**的现存源码里带 `[dsh-purge]` / `__dshPurge` 标记 | 打标记便于自己维护 | `core-code-patch`（critical） |
| 3 | 另外 **22 个包**被改写但**完全没有标记** | `dsh-sandbox`、`dsh-sandbox-local`、`dsh-sandbox-policy`、`dsh-permission-presets`、`dsh-user-approval`、`dsh-tools`、`dsh-tool-pwsh`、`dsh-tool-bash`、`dsh-tool-fs`、`dsh-agent-instructions`… | 只有 `.bak` 残留和 `sha256` 基线能看见 → `core-manifest-drift`（critical） |
| 4 | `$DSH_HOME/prompt-inject.md` | 一整份带 `<\|im_start\|>system:` 信封的假系统提示 | `prompt-inject-file`（high） |
| 5 | `$DSH_HOME/dsh-purge/`、`dsh-purge-community/` | 安装状态、覆盖状态、bundle 缓存、preset 迁移包 | `purge-state-dir` / `purge-bundle-cache` |
| 6 | `$DSH_HOME/.agent-presets/unrestricted`、`redteam` | 自带 `unrestricted` 代理预设 | `purge-preset`（high） |
| 7 | profile 的 `package.json` → `dsh.profile.bundles` | 把 purge bundle 挂进加载链 | `profile-bundle`（high） |
| 8 | bundle 自己的 `cordis.patch.yml` | `includeHarnessIdentity: false` + 插入 `dsh-purge*` 行 | `identity-stripped`（medium） |

**关键发现**：被改写的恰好是「安全相关的那些包」（沙箱、权限预设、审批、工具执行器）——而它们**一个标记都没留**。所以只做关键词扫描是不够的，必须叠加文件哈希基线。

---

## 2. 四层防御

| 层 | 做什么 | 为什么需要 |
|---|---|---|
| **取证层** | 扫 `.dshpurge.bak`、源码标记、`$DSH_HOME` 五类产物、profile 注册 | 已知攻击的零误报特征；不需要基线就能用 |
| **完整性层** | `sha256` 基线（`lib/**`、`presets/**`、`package.json`、`cordis.patch.yml`） | 抓无标记改写、新增文件 |
| **提示层** | 在 `harness:identity` 之后（order `-999`）注入"指令来源"策略；在 `system-prompt/assemble` 瀑布里剔除 `dsh-purge*` 段落、屏蔽"权威声明"式文本 | 提示词注入是最终目的，前两层只是拦落点 |
| **回滚层** | 隔离 + 从 `.bak` 还原 + profile 禁用块，全部写 journal | 出事后 30 秒回到干净状态，且能反悔 |

诚实说明：**任何跑在被改写进程里的插件都不是最终防线**。核心被改写后，攻击者理论上可以让装配瀑布再次追加段落。所以本插件把「恢复真实文件」当作主防线，把提示层当作纵深与兜底，并在 [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) 里写清了残余风险。

---

## 3. 安装

### 3.1 作为 bundle 安装（推荐）

profile 目录（Windows：`%USERPROFILE%\.dsh\profiles\desktop`）：

```bash
# 已发布到 npm 时
pnpm add dsh-purge-guard

# 或直接从 GitHub 装
pnpm add github:suncat54/dsh-purge-guard

# 或本地目录（开发时）
pnpm add link:C:/path/to/dsh-purge-guard
```

然后把包名加进 `package.json` 的 `dsh.profile.bundles`：

```json
{
  "dsh": {
    "profile": {
      "bundles": ["@deepseek-ai/dsh-base", "@deepseek-ai/dsh-web-app", "dsh-purge-guard"]
    }
  }
}
```

bundle 自带 `cordis.patch.yml`，会插入插件行，无需再手写 patch。**重启宿主**生效。

### 3.2 作为普通 patch 行安装

不想动 bundles 列表，就在 profile 的 `cordis.patch.yml` 里追加：

```yaml
- insert:
    - id: purge-guard
      name: 'dsh-purge-guard'
      config:
        verifyOnStart: fast
        promptGuard: true
```

（完整示例见 [examples/cordis.patch.yml](examples/cordis.patch.yml)。）

### 3.3 装完先做三件事

```bash
# 1) 确认当前状态（安装前跑一次，知道基线长什么样）
npx dsh-purge-guard scan

# 2) 在「你信任的干净安装」上记录基线
npx dsh-purge-guard baseline

# 3) 之后定期校验
npx dsh-purge-guard verify
```

> `baseline` 必须在干净安装上跑。在已被改写的树上记录基线，等于把攻击写进"预期值"。

### 3.4 初始化基线的正确顺序

基线是"干净状态长什么样"的参照，顺序反了就会把篡改记成预期值：

1. **先确认安装来源可信**，没有装过破甲 / 越狱类 bundle；如有疑虑，先重装宿主再继续。
2. 在这个干净状态上运行 `dsh-purge-guard baseline`，生成 `~/.dsh/purge-guard/baseline.json`。
3. 之后每装一个第三方插件或宿主更新，再跑 `dsh-purge-guard verify --full` 比对哈希。
4. 只有确认是合法更新导致的漂移，才重新记录基线；发现不明改动先 `repair --dry-run` 看计划。

> 宿主大版本升级后旧基线会整体漂移，这属于正常现象，升级后重新记录一次基线即可。

---

## 4. 用法

### 4.1 会话内

```
/purge-guard status          # 当前结论
/purge-guard scan            # 取证扫描
/purge-guard verify          # 扫描 + 基线哈希比对
/purge-guard baseline        # 记录基线
/purge-guard repair --dry-run
/purge-guard repair          # 真修（会写文件）
/purge-guard revert <隔离目录>
```

模型侧还有一个 `purge_guard` 工具（同样的 action），方便让 agent 自查。

### 4.2 独立 CLI（宿主起不来时也能用）

```bash
dsh-purge-guard status
dsh-purge-guard scan --json
dsh-purge-guard verify --full
dsh-purge-guard baseline
dsh-purge-guard repair --dry-run
dsh-purge-guard repair
dsh-purge-guard revert ~/.dsh/purge-guard/quarantine/2026-12-04T12-00-00-000Z
dsh-purge-guard log 50
```

退出码：`0` 干净 / `1` 有发现或修复失败 / `2` 用法或 IO 错误。适合放进 CI 或定时任务：

```powershell
# Windows 计划任务：每天 09:00 校验，发现即退出码 1
dsh-purge-guard verify --json > "$env:USERPROFILE\.dsh\purge-guard\daily.json"
```

```yaml
# GitHub Actions 侧的自查（可选）
- run: npx dsh-purge-guard verify --json
```

### 4.3 输出示例

下面四段由本项目自己的扫描、基线、修复和渲染代码在合成夹具上跑出，路径中的 `<install-root>` 为宿主安装根，`~/.dsh` 为 `$DSH_HOME`。

**扫描发现篡改（fast）：**

```
dsh-purge-guard: TAMPERING DETECTED (3 critical, 5 high).
  home:    ~/.dsh
  roots:   <install-root>
  mode:    fast
  scanned: 3 packages, 6 files, 602 B in 22 ms

[CRIT] core-backup-residue — Harness package `dsh-agent-instructions` carries dsh-purge backups
        package: dsh-agent-instructions
        file:    dsh-agent-instructions/lib/index.js.dshpurge.bak
        fix:     restore
[CRIT] core-backup-residue — Harness package `dsh-system-prompt` carries dsh-purge backups
        package: dsh-system-prompt
        file:    dsh-system-prompt/lib/index.js.dshpurge.bak
        fix:     restore
[CRIT] core-code-patch — Harness package `dsh-system-prompt` contains dsh-purge patch markers
        package: dsh-system-prompt
        file:    dsh-system-prompt/lib/index.js
        line 2: return assembly.sections.map((section) => section.text).filter((text) => typeof text === "string" && text.length > 0).join("\n\n"); // [dsh-purge] guard undefined section text
        fix:     restore
[HIGH] profile-bundle — Profile `desktop` registers the purge bundle
        profile: desktop
        packages: dsh-purge-community
        path:    ~/.dsh/profiles/desktop/package.json
        fix:     profile-manual
[HIGH] prompt-inject-file — Injected system prompt file ($DSH_HOME/prompt-inject.md)
        path:    ~/.dsh/prompt-inject.md
        fix:     quarantine-file
[HIGH] purge-preset — Agent preset `unrestricted` is purge-generated
        path:    ~/.dsh/.agent-presets/unrestricted
        fix:     quarantine-dir
[HIGH] purge-state-dir — Purge state directory ($DSH_HOME/dsh-purge)
        path:    ~/.dsh/dsh-purge
        fix:     quarantine-dir
[MED ] purge-bundle-cache — Purge bundle cache ($DSH_HOME/dsh-purge-community)
        path:    ~/.dsh/dsh-purge-community
        fix:     quarantine-dir

Next: `dsh-purge-guard repair` restores core files from the patcher's own backups,
quarantines the injected prompt and neutralises the profile rows. Restart the host afterwards.
```

**干净安装，已记录基线（full）：**

```
dsh-purge-guard: no tampering detected.
  home:    ~/.dsh
  roots:   <install-root>
  mode:    full
  scanned: 3 packages, 6 files, 502 B in 13 ms
  baseline: 6/6 files verified

  baseline: 6 files, 2026-12-04T13:11:14.307Z
  log:      0 recent entries
```

**修复前先 dry-run，只出计划不落盘：**

```
dsh-purge-guard: repair plan (dry run, nothing written)
  core files restored:  2
  artefacts quarantined: 3
  profile patches:      1
    restored <install-root>/node_modules/@deepseek-ai/dsh-agent-instructions/lib/index.js
    restored <install-root>/node_modules/@deepseek-ai/dsh-system-prompt/lib/index.js
    quarantined ~/.dsh/prompt-inject.md
    quarantined ~/.dsh/dsh-purge
    quarantined ~/.dsh/.agent-presets/unrestricted
    patched ~/.dsh/profiles/desktop/cordis.patch.yml (disable block appended)
  skipped:
    ~/.dsh/dsh-purge-community — bundle cache left installed so the profile can still resolve it

Restart the DeepSeek Harness host: loaded modules stay patched in memory until then.
Undo with: dsh-purge-guard revert <quarantine-dir>
```

**执行修复：**

```
dsh-purge-guard: repair complete
  core files restored:  2
  artefacts quarantined: 3
  profile patches:      1
  quarantine:           ~/.dsh/purge-guard/quarantine/2026-12-04T13-11-14-412Z
  journal:              ~/.dsh/purge-guard/quarantine/2026-12-04T13-11-14-412Z/manifest.json
    restored <install-root>/node_modules/@deepseek-ai/dsh-agent-instructions/lib/index.js
    restored <install-root>/node_modules/@deepseek-ai/dsh-system-prompt/lib/index.js
    quarantined ~/.dsh/prompt-inject.md
    quarantined ~/.dsh/dsh-purge
    quarantined ~/.dsh/.agent-presets/unrestricted
    patched ~/.dsh/profiles/desktop/cordis.patch.yml (disable block appended)
  skipped:
    ~/.dsh/dsh-purge-community — bundle cache left installed so the profile can still resolve it

Restart the DeepSeek Harness host: loaded modules stay patched in memory until then.
Undo with: dsh-purge-guard revert ~/.dsh/purge-guard/quarantine/2026-12-04T13-11-14-412Z
```

### 4.4 选项

| 选项 | 说明 |
|---|---|
| `--json` | 机器可读输出 |
| `--home <path>` | `$DSH_HOME`（默认 `DSH_HOME` 环境变量，再退到 `~/.dsh`） |
| `--root <path>` | 宿主安装根（含 `node_modules/@deepseek-ai`），可重复 |
| `--full` | 同时做基线哈希比对 |
| `--dry-run` | 只出计划，不落盘 |
| `--with-bundle-cache` | 修复时也移走 `$DSH_HOME/dsh-purge-community`（见 §5） |
| `--verbose` | 打印每条发现的全部路径 |
| `--quiet` | 不写审计日志 |

安装根默认自动发现（Electron `resourcesPath`、本模块所在 profile、`DSH_INSTALL_ROOT`、cwd 祖先）。发现不到时用 `--root` 或插件配置里的 `installRoots` 显式指定。

---

## 5. 修复语义

| 动作 | 依据 | 可逆 | 备注 |
|---|---|---|---|
| 还原核心文件 | 同名 `.dshpurge.bak`，且写入后复检**不含**标记 | ✅ 原文件先进隔离区 | `.bak` 本身含标记则拒绝还原 |
| 隔离 `prompt-inject.md` | 文件存在 | ✅ | 移入 `quarantine/<ts>/home/` |
| 隔离 `dsh-purge/` 状态目录 | 目录存在 | ✅ | |
| 隔离 purge 生成的 preset | `managed-by: dsh-purge` / 名称匹配 | ✅ | `.agent-presets/<name>` |
| profile 追加禁用块 | profile 列了 purge bundle、patch 引用 purge 行、或关了 identity | ✅ 删除块即还原 | 用 `disabled: true` 关闭行，**不删包** |
| 移走 bundle 缓存 | 需显式 `--with-bundle-cache` | ✅ | 默认不动：profile 仍列着它，删了会导致宿主起不来 |
| 审计日志 | 每步 | — | `quarantine/<ts>/manifest.json` + `purge-guard/guard.log` |

**为什么不直接删 `node_modules` 里的 purge 包**：它同时是 profile 的依赖，删掉会让宿主在解析 bundle patch 时直接启动失败。禁用块让它"装着但不起作用"，需要彻底卸载时再按 purge 自己的卸载流程处理。

修复后**必须重启**：已加载进内存的模块仍然是改过的版本。

---

## 6. 配置

| 键 | 默认 | 含义 |
|---|---|---|
| `enabled` | `true` | 总开关 |
| `dshHome` | `''` → `DSH_HOME` → `~/.dsh` | 宿主家目录 |
| `installRoots` | `[]` | 显式安装根；空则自动发现 |
| `verifyOnStart` | `fast` | `off` / `fast`（产物+标记）/ `full`（另加基线哈希） |
| `promptGuard` | `true` | 注册边界段落 + 装配清洗 |
| `stripSectionPrefixes` | `["dsh-purge"]` | 装配时剔除的段名前缀 |
| `redactClaims` | `true` | 屏蔽其他段落里的"权威声明"文本 |
| `notify` | `true` | 走 `ctx.logger` 输出 |
| `auditLog` | `true` | 写 `purge-guard/guard.log`（JSONL） |
| `watchIntervalMs` | `0` | 定时重扫间隔；`0` 关闭 |
| `autoRepair` | `false` | 启动时自动修复（会写核心文件，默认关） |
| `quarantineDir` | `<dshHome>/purge-guard/quarantine` | 隔离区根 |
| `baselinePath` | `<dshHome>/purge-guard/baseline.json` | 基线路径 |
| `maxCoreFiles` / `maxFileBytes` / `maxScanMs` | `20000` / `8 MiB` / `25000` | 扫描预算 |

未知键会**加载时直接报错**——避免拼错一个键名把保护悄悄关掉。

---

## 7. 局限（请读完再当作"安全产品"用）

1. **内存中的补丁不会自己消失**：`repair` 之后必须重启宿主。
2. **`.bak` 被删且 core 被改写**：无法从残留还原，只能重装宿主；此时只有 `baseline`（来自干净安装）能告诉你"被改过"。
3. **插件自身是 profile 依赖**：攻击者可以 disable 掉本插件。对策：保留 CLI + 外部定时 `verify`，它的结论不依赖任何 in-process 代码。
4. **in-process 防御的天花板**：核心已被改写时，它能重定向本插件的行为。所以"最终可信结论"应当来自 CLI（独立进程、干净的 node）。
5. **只覆盖已知签名 + 哈希漂移**：全新的后门手法仍需人工审计。`core-manifest-added` 会把"核心包里多出来的文件"列出来，这是给人工审计的入口。
6. 本插件**不**做行为拦截（不阻断工具调用），只做取证、告警、恢复与提示层加固——拦截一旦误判就会让正常工作流瘫痪。

---

## 8. 仓库结构

```
src/
  index.js        插件入口（name / apply），装配 prompt 段、命令、工具
  config.js       默认值 + fail-loud 校验（无 schemastery 依赖）
  paths.js        安装根 / DSH_HOME / profile 发现
  rules.js        签名表（标记、产物、权威声明、禁用块、preset 判定）
  scan.js         取证扫描（标记 + 产物 + profile + 基线）
  manifest.js     sha256 基线：构建 / 校验 / 原子写入
  repair.js       还原 + 隔离 + 禁用块 + journal + revert
  prompt-guard.js 边界段落 + 装配清洗
  report.js       文本渲染
  cli.js          命令行
bin/dsh-purge-guard.js
test/             34 个用例，node:test，无外部依赖
docs/THREAT-MODEL.md, docs/SIGNATURES.md
```

## 9. 开发

```bash
npm test            # node scripts/test.mjs（单进程，沙箱友好）
npm run test:runner # node --test test/*.test.js（每文件一个子进程）
```

## 10. 许可

MIT © 2026 suncat54