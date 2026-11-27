# warden-action

[English](README.md)

`warden-action` 借助[源蜥安全分析平台](https://cybersec.antgroup.com/)，检查公开 GitHub 或 Gitee 仓库中的依赖漏洞、开源许可证问题，以及硬编码账密等敏感信息泄漏。它可以作为 **GitHub Action** 使用，也可以作为 **Node.js 命令行工具**使用。

它只把仓库地址和分支发给源蜥，不上传本地文件，也不会执行仓库代码。

## 目录

- [工作原理](#工作原理)
- [快速开始](#快速开始)
- [GitHub Action](#github-action)
- [失败策略](#失败策略)
- [JSON 报告](#json-报告)
- [命令行工具](#命令行工具)
- [安全说明](#安全说明)
- [开发](#开发)
- [参考资料](#参考资料)

## 工作原理

1. **确定目标**：优先使用显式输入，其次是 GitHub 事件（Action）或本地 Git 仓库（CLI）。
2. **扫描**：把仓库提交给源蜥，由源蜥自行克隆，然后轮询，直到扫描完成、失败或超过 `timeout_seconds`。
3. **收集结果**：按 `scan_type` 拉取所有分页的漏洞、许可证和/或敏感信息风险数据。在源蜥中已标记为 `已修复`、`误报` 或 `忽略` 的问题会被排除，敏感信息风险对应的状态码为 `5`、`6`/`7` 和 `9`。
4. **评估策略**：根据阈值得出 `PASSED` 或 `FAILED`，并通过注解、输出参数和 job summary（Action）或 stdout 和退出码（CLI）报告。

Warden 不会把缺失的报告当作没有风险。源蜥会标明许可证报告和敏感信息报告是否就绪：报告仍在生成时，Warden 会在与扫描相同的 `timeout_seconds` 内等待；源蜥表示检测失败或从未执行时，运行会失败。源蜥会一直返回项目最近一次成功的敏感信息报告，直到新的扫描替换它，因此 Warden 只采用 `scanJobId` 等于 `scan_id` 的报告。

## 快速开始

1. 在**源蜥 > 团队管理 > 访问令牌**中创建令牌。
2. 把它保存为 GitHub 仓库 Secret `YUANXI_TOKEN`。
3. 添加工作流：

```yaml
name: Warden

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: oss-infra/warden-action@main
        with:
          token: ${{ secrets.YUANXI_TOKEN }}
```

扫描在源蜥远程执行，所以不需要 `actions/checkout`。Action 不使用 `GITHUB_TOKEN`。fork 仓库发起的 PR 请参考 [Fork PR](#fork-pr)。

> [!NOTE]
> 示例使用 `@main`。发布 `v1` 标签后，建议固定为 `oss-infra/warden-action@v1`。

## GitHub Action

### 扫描目标

`repository` 和 `branch` 会覆盖从事件中解析出的对应值。两者都设置时完全不读取事件，因此适用于任意事件。否则按以下规则确定：

| 事件                                    | 仓库                | 分支                    |
| --------------------------------------- | ------------------- | ----------------------- |
| `pull_request`、`pull_request_target`   | PR 来源（head）仓库 | PR 来源（head）分支     |
| `push`、`workflow_dispatch`、`schedule` | 事件仓库            | `refs/heads/*` 对应分支 |

PR 扫描的是来源分支，不是目标分支，也不是 GitHub 临时生成的 merge ref。推送标签时没有对应分支，请同时设置 `repository` 和 `branch`。

如果 GitHub/Gitee HTTPS 地址没有 `.git` 后缀，会自动补上，因为源蜥要求这种格式。

### Fork PR

GitHub 不会把仓库 Secrets 提供给由 fork 触发的 `pull_request` 工作流。要扫描公开 fork 的 PR，请使用 `pull_request_target`：

```yaml
on:
  pull_request_target:
    types: [opened, synchronize, reopened]

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: oss-infra/warden-action@main
        with:
          token: ${{ secrets.YUANXI_TOKEN }}
```

> [!WARNING]
> 本 Action 不会 checkout 或执行 PR 代码。使用 `pull_request_target` 时，不要在同一个 job 中加入 checkout 或执行不可信 PR 代码的步骤。

### 输入参数

| 参数                         | 默认值                          | 说明                                                                                            |
| ---------------------------- | ------------------------------- | ----------------------------------------------------------------------------------------------- |
| `token`                      | **必填**                        | 源蜥访问令牌                                                                                    |
| `scan_type`                  | `all`                           | 要拉取和评估的结果：`security`、`licenses`、`sensitive` 或 `all`（别名：`stc` = security，`sca` = licenses） |
| `repository`                 | 事件解析                        | 公开 GitHub/Gitee 仓库地址                                                                      |
| `branch`                     | 事件解析                        | 要扫描的分支                                                                                    |
| `project_name`               | 自动生成                        | 稳定的源蜥项目名，1-30 个字符                                                                   |
| `fail_on_severity`           | `high`                          | 触发阻断的最低等级：`warning`、`low`、`medium`、`high`、`critical`、`none`                      |
| `fail_on_license_conflict`   | `true`                          | 项目许可证与组件许可证冲突时失败                                                                |
| `fail_on_license_risk`       | `false`                         | 组件许可证被标记为风险时失败                                                                    |
| `fail_on_sensitive_severity` | `high`                          | 敏感信息风险触发阻断的最低等级，取值与 `fail_on_severity` 相同                                  |
| `enforce_policy`             | `true`                          | 设为 `false` 即 review 模式：问题只以 warning 报告，不使任务失败                                |
| `timeout_seconds`            | `1200`                          | 等待扫描及其报告完成的最长时间                                                                  |
| `poll_interval_seconds`      | `10`                            | 两次状态查询之间的间隔                                                                          |
| `api_base_url`               | `https://cybersec.antgroup.com` | 源蜥 API 地址                                                                                   |
| `debug`                      | `false`                         | 输出 API 请求和完整响应，敏感信息已脱敏                                                         |

布尔类型的参数只接受 `true` 或 `false`。不设置 `project_name` 时，会用仓库名和分支生成项目名。超过 30 个字符的名称会被截断并加上短哈希，确保名称唯一且稳定。

### 输出参数

| 参数                | 说明                           |
| ------------------- | ------------------------------ |
| `result`            | `PASSED` 或 `FAILED`           |
| `status`            | 源蜥最终扫描状态               |
| `project_id`        | 源蜥项目 ID                    |
| `scan_id`           | 源蜥扫描任务 ID                |
| `share_link`        | 报告链接（源蜥返回时才有）     |
| `vulnerabilities`   | 待处置漏洞数量                 |
| `license_risks`     | 许可证有风险的组件数量         |
| `license_conflicts` | 项目许可证冲突数量             |
| `sensitive_risks`   | 待处置敏感信息风险数量         |
| `json`              | 完整的[结构化报告](#json-报告) |

如果扫描或 API 调用失败，只会设置 `result`（`FAILED`），其他输出为空，所以使用报告前请先判断 `json != ''`。

Action 还会写入 job summary（结果、数量和报告链接），并为每类问题最多添加 20 条注解，漏洞和敏感信息风险按严重程度从高到低排列。`enforce_policy` 为 `true` 时阻断项显示为 error，其余显示为 warning。GitHub 每个 step 最多只显示 10 条 error 和 10 条 warning 注解，完整列表请查看 `json` 输出。

### 在后续步骤中使用报告

```yaml
- uses: oss-infra/warden-action@main
  id: warden
  with:
    token: ${{ secrets.YUANXI_TOKEN }}
    enforce_policy: false

- if: always() && steps.warden.outputs.json != ''
  env:
    WARDEN_REPORT: ${{ steps.warden.outputs.json }}
  run: printf '%s\n' "$WARDEN_REPORT" | jq . > warden-report.json
```

完整示例见 [.github/workflows/pull-request.yml](.github/workflows/pull-request.yml)（阻断合并的 PR 门禁）和 [.github/workflows/warden.yml](.github/workflows/warden.yml)（review 模式的自扫描，可手动触发并发送钉钉通知）。

## 失败策略

满足以下**任一**条件时，结果为 `FAILED`：

- 有漏洞的等级达到或高于 `fail_on_severity`；
- `fail_on_license_conflict` 为 `true`，并且至少有一个许可证冲突；
- `fail_on_license_risk` 为 `true`，并且至少有一个组件许可证被标记为风险；
- 有敏感信息风险的等级达到或高于 `fail_on_sensitive_severity`。

风险等级从低到高：

| 输入值     | 源蜥漏洞等级 | 源蜥敏感信息等级 |
| ---------- | ------------ | ---------------- |
| `warning`  | 警告         | `Warn`           |
| `low`      | 低危         | `Low`            |
| `medium`   | 中危         | `Medium`         |
| `high`     | 高危         | `High`           |
| `critical` | 严重         | `Urgent`         |

`fail_on_severity` 和 `fail_on_sensitive_severity` 接受任一列的值，不区分大小写。`none` 表示该类问题不会导致失败。等级为空或无法识别的问题（包括敏感信息等级 `Unknown`）不会阻断。

默认情况下，高危、严重的漏洞和敏感信息风险，以及任何许可证冲突都会导致失败。风险组件许可证只报告，不阻断。

源蜥目前把大多数硬编码凭据（如私钥、AccessKey 和 Token）评为 `Medium`，因此在默认的 `high` 下它们只报告、不阻断。如需阻断，请设置 `fail_on_sensitive_severity: medium`，本仓库自己的工作流就是这样配置的。

`enforce_policy` 只决定任务是否失败，不影响结果：

| `enforce_policy` | 策略结果      | 任务表现                        |
| ---------------- | ------------- | ------------------------------- |
| `true`           | `FAILED`      | step 失败                       |
| `false`          | `FAILED`      | step 通过，问题以 warning 报告  |
| 任意             | 扫描/API 异常 | step 失败，`result` 为 `FAILED` |

PR 门禁请使用 `enforce_policy: true`，定时扫描或仅供参考的扫描请使用 `false`。

## JSON 报告

`json` 输出与 `warden --json` 生成的是同一种带版本号的报告：

```jsonc
{
  "schemaVersion": "1.1",
  "target":  { "repository": "...", "branch": "main", "scanType": "all" },
  "scan":    { "status": "扫描完成", "projectName": "...", "projectId": "...", "scanId": "...",
               "shareLink": "...", "projectPackage": "JAVA(Maven)", "licensePackage": "maven" },
  "result":  "FAILED",
  "summary": { "vulnerabilities": 3, "blockingVulnerabilities": 1, "licenseRisks": 0, "licenseConflicts": 1,
               "sensitiveRisks": 2, "blockingSensitiveRisks": 1 },
  "details": {
    "vulnerabilities": [], "licenses": [], "sensitiveRisks": [],
    "blockingVulnerabilities": [], "licenseRisks": [], "licenseConflicts": [], "blockingSensitiveRisks": []
  }
}
```

`details` 保留源蜥返回的全部字段，包括此处没有列出的新字段。唯一的例外是敏感信息风险的命中原文（`sensitiveInfo` 中的 `evidence`、`evidenceText` 和 `highLightLineList`），Warden 会丢弃这些字段，避免泄漏的密钥出现在日志、输出参数和 artifact 中。每条敏感信息风险包含 `id`、`subject`、`type`、`rank` 和 `status`，可能包含 `detectTime`、`remark`，以及含 `ruleCode` 和 `filePath` 的 `sensitiveInfo`。

Schema `1.1` 在 `summary` 和 `details` 中新增了 `sensitiveRisks` 和 `blockingSensitiveRisks` 字段。

## 命令行工具

需要 Node.js 24 或更高版本。CLI 不依赖 GitHub，可以在本机或任意 CI 系统中运行。

### 安装

```bash
git clone https://github.com/oss-infra/warden-action.git
```

`dist/cli/index.js` 是自包含的打包产物，无需 `pnpm install` 即可运行：

```bash
node warden-action/dist/cli/index.js --help
```

如果想在任意目录下直接使用 `warden` 命令，可以在 shell 配置文件中添加别名：

```bash
alias warden="node $HOME/path/to/warden-action/dist/cli/index.js"
```

如果要从源码运行，请在 `warden-action` 目录中执行 `pnpm install`，然后执行 `pnpm warden`。pnpm 会在包目录中运行脚本，所以除非传入 `--repository` 和 `--branch`，`pnpm warden` 扫描的是 `warden-action` 自身。

### 提供令牌

CLI 依次从 `--token`、`WARDEN_TOKEN`、`YUANXI_TOKEN` 读取令牌，并会加载当前目录下的 `.env`。建议用环境变量而不是 `--token`，避免令牌留在 shell 历史中：

```bash
export YUANXI_TOKEN=your-token
```

如果把令牌写进 `.env` 文件，请确认该文件已被 git 忽略。

### 扫描本地项目

在 Git 仓库目录中执行 `warden`，会扫描当前分支的 `remote.origin.url`：

```bash
cd ~/code/my-project
warden
```

仓库由源蜥自行克隆，因此：

- 请先推送分支。未提交或未推送的改动不会被扫描。
- 仓库必须是 GitHub 或 Gitee 上的公开仓库。SSH 地址（`git@github.com:owner/repo.git`）与 HTTPS 地址同样可用。
- 处于 detached HEAD（CI 中常见）时没有当前分支，请传入 `--branch`。

不在本地仓库目录中时，同时传入 `--repository` 和 `--branch` 即可扫描任意公开仓库：

```bash
warden --repository https://github.com/example/project --branch main
```

### 参数与退出码

可以用参数覆盖默认值：

```bash
warden \
  --repository https://github.com/example/project \
  --branch main \
  --scan-type security \
  --fail-on-severity critical \
  --json
```

CLI 参数与 Action 输入一一对应，但使用短横线命名（例如 `fail_on_severity` 对应 `--fail-on-severity`），其中 `--debug` 是不带值的开关。CLI 还支持 `--json`（把报告输出到 stdout）和 `--help`。不加 `--json` 时，每个问题输出一行（按严重程度从高到低），最后输出已扫描类别的摘要。导致策略失败的问题以 `[blocking]` 开头。进度、重试和调试日志写到 stderr，所以 stdout 可以直接交给程序解析。

| 退出码 | 含义                                |
| ------ | ----------------------------------- |
| `0`    | 策略通过                            |
| `1`    | 策略未通过                          |
| `2`    | 配置、网络、API、扫描失败或超时错误 |

CLI 没有 `enforce_policy`。如果只想报告问题、不让脚本失败，可以把退出码 `1` 视为成功：

```bash
warden --json > warden-report.json || [ $? -eq 1 ]
jq '.result, .summary' warden-report.json
```

## 安全说明

- 源蜥要求把令牌放在 URL 查询参数中。Action 会把令牌注册为 secret，让 GitHub 在日志中屏蔽它，`debug` 输出也会脱敏。请勿在 CI 中开启 HTTP 跟踪（例如 `NODE_DEBUG=http`）。
- 每个 API 请求 60 秒超时。状态查询和结果查询在遇到网络错误、HTTP 429 或 5xx 响应时最多重试两次；提交扫描从不重试，避免网络抖动时重复发起扫描。`timeout_seconds` 限制等待扫描及其报告的时间。超时后源蜥上的扫描不会被取消。
- 日志、注解和报告中的敏感信息风险只列出文件和检测规则，不包含命中原文。

## 开发

```bash
git clone git@github.com:oss-infra/warden-action.git
cd warden-action
pnpm install
pnpm check        # 类型检查 + 测试 + 构建
```

没有 CI 工作流会执行 `pnpm check`，请在提交 PR 前自行运行。PR 工作流使用 `pull_request_target`，从目标分支的 base 提交运行 Action，因此 PR 自身对 Action 的修改不会在其检查中生效。

| 路径                     | 职责                                   |
| ------------------------ | -------------------------------------- |
| `src/action.ts`          | Action 入口：读取输入、注解、输出      |
| `src/cli.ts`             | CLI 入口：参数、Git 默认值、退出码     |
| `src/config.ts`          | 校验并规范化输入，生成 `ScanConfig`    |
| `src/github-context.ts`  | 从 GitHub 事件解析扫描目标             |
| `src/run.ts`             | 组装 API 客户端、扫描器和策略          |
| `src/scanner.ts`         | 扫描生命周期：创建、等待报告、分页拉取 |
| `src/api-client.ts`      | 源蜥 HTTP 客户端、重试、调试脱敏       |
| `src/policy.ts`          | 等级阈值与通过/失败判定                |
| `src/format.ts`          | 问题列表、摘要与结构化 JSON 报告       |
| `src/types.ts`           | 源蜥 API 与内部类型                    |
| `scripts/batch-scan.mjs` | 基于 GitHub 组织 CSV 导出批量扫描仓库  |

`dist/index.js`（Action）和 `dist/cli/index.js`（CLI）是提交到仓库的打包产物。修改 `src/` 后，请执行 `pnpm build` 并提交 `dist/`。

## 参考资料

- [源蜥安全分析平台](https://cybersec.antgroup.com/)
- [YASA Engine](https://github.com/antgroup/YASA-Engine)
