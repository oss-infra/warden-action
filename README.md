# warden-action

[简体中文](README_CN.md)

`warden-action` checks a public GitHub or Gitee repository for vulnerable dependencies, open-source license problems, and leaked sensitive information such as hardcoded credentials, using the [Yuanxi security analysis platform](https://cybersec.antgroup.com/). You can run it as a **GitHub Action** or as a **Node.js CLI**.

It sends only the repository URL and branch to Yuanxi. It does not upload local files and never runs repository code.

## Contents

- [Contents](#contents)
- [How It Works](#how-it-works)
- [Quick Start](#quick-start)
- [GitHub Action](#github-action)
  - [Scan Target](#scan-target)
  - [Fork Pull Requests](#fork-pull-requests)
  - [Inputs](#inputs)
  - [Outputs](#outputs)
  - [Using the Report in Later Steps](#using-the-report-in-later-steps)
- [Failure Policy](#failure-policy)
- [JSON Report](#json-report)
- [CLI](#cli)
  - [Install](#install)
  - [Provide the Token](#provide-the-token)
  - [Scan a Local Project](#scan-a-local-project)
  - [Options and Exit Codes](#options-and-exit-codes)
- [Security Notes](#security-notes)
- [Development](#development)
- [References](#references)

## How It Works

1. **Resolve the target.** Uses explicit inputs first, then the GitHub event (Action) or the local Git checkout (CLI).
2. **Scan.** Submits the repository to Yuanxi, which clones it, then polls until the scan completes, fails, or `timeout_seconds` runs out.
3. **Collect results.** Fetches every page of vulnerabilities, license data, and/or sensitive information risks, depending on `scan_type`. Findings marked in Yuanxi as fixed (`已修复`), false positive (`误报`), or ignored (`忽略`) are left out. For sensitive information risks, these are status codes `5`, `6`/`7`, and `9`.
4. **Evaluate the policy.** Decides `PASSED` or `FAILED` from your thresholds and reports it through annotations, outputs, and the job summary (Action) or stdout and the exit code (CLI).

Warden never reads a missing report as a clean one. Yuanxi reports whether its license and sensitive information reports are ready. Warden waits for a report that is still being prepared, within the same `timeout_seconds` as the scan, and fails the run when Yuanxi says detection failed or never ran. Yuanxi keeps serving a project's last successful sensitive information report until a newer scan replaces it, so Warden only uses that report when its `scanJobId` equals `scan_id`.

## Quick Start

1. In **Yuanxi > Team management > Access tokens**, create a token.
2. Save it as the GitHub repository secret `YUANXI_TOKEN`.
3. Add a workflow:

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

You do not need `actions/checkout`, because the scan runs remotely on Yuanxi. The Action doesn't use `GITHUB_TOKEN`. For pull requests from forks, see [Fork Pull Requests](#fork-pull-requests).

> [!NOTE]
> These examples use `@main`. Once a `v1` tag is published, pin to `oss-infra/warden-action@v1`.

## GitHub Action

### Scan Target

`repository` and `branch` override the values worked out from the event. If you set both, the event isn't read at all, so the Action works with any event. Otherwise it uses:

| Event                                   | Repository                  | Branch                     |
| --------------------------------------- | --------------------------- | -------------------------- |
| `pull_request`, `pull_request_target`   | PR head (source) repository | PR head (source) branch    |
| `push`, `workflow_dispatch`, `schedule` | Event repository            | Branch from `refs/heads/*` |

Pull requests are scanned from their source branch, not the base branch or GitHub's temporary merge ref. Tag pushes don't point to a branch, so set both `repository` and `branch` for them.

GitHub and Gitee HTTPS URLs get a `.git` suffix if they don't already have one, because Yuanxi expects it.

### Fork Pull Requests

GitHub does not give repository secrets to `pull_request` workflows triggered from forks. To scan public fork PRs, use `pull_request_target`:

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
> This Action never checks out or runs pull request code. When you use `pull_request_target`, don't add steps to the same job that check out or run untrusted PR code.

### Inputs

| Input                        | Default                         | Description                                                                      |
| ---------------------------- | ------------------------------- | -------------------------------------------------------------------------------- |
| `token`                      | **required**                    | Yuanxi access token                                                              |
| `scan_type`                  | `all`                           | Results to fetch and evaluate: `security`, `licenses`, `sensitive`, or `all` (aliases: `stc` = security, `sca` = licenses) |
| `repository`                 | from event                      | Public GitHub/Gitee repository URL                                               |
| `branch`                     | from event                      | Branch to scan                                                                   |
| `project_name`               | generated                       | Stable Yuanxi project name, 1-30 characters                                      |
| `fail_on_severity`           | `high`                          | Lowest blocking severity: `warning`, `low`, `medium`, `high`, `critical`, `none` |
| `fail_on_license_conflict`   | `true`                          | Fail when the project license conflicts with a component license                 |
| `fail_on_license_risk`       | `false`                         | Fail when a component license is flagged as risky                                |
| `fail_on_sensitive_severity` | `high`                          | Lowest blocking sensitive information severity, with the same levels as `fail_on_severity` |
| `enforce_policy`             | `true`                          | `false` = review mode: report findings as warnings without failing the job       |
| `timeout_seconds`            | `1200`                          | Maximum time to wait for the scan and its reports                                |
| `poll_interval_seconds`      | `10`                            | Delay between status checks                                                      |
| `api_base_url`               | `https://cybersec.antgroup.com` | Yuanxi API origin                                                                |
| `debug`                      | `false`                         | Log API requests and full responses, with secrets redacted                       |

Boolean inputs accept only `true` or `false`. If you omit `project_name`, it is built from the repository name and branch. Names longer than 30 characters are shortened and given a short hash so they stay unique and stable.

### Outputs

| Output              | Description                                     |
| ------------------- | ----------------------------------------------- |
| `result`            | `PASSED` or `FAILED`                            |
| `status`            | Final Yuanxi scan status                        |
| `project_id`        | Yuanxi project ID                               |
| `scan_id`           | Yuanxi scan task ID                             |
| `share_link`        | Report link, if Yuanxi returns one              |
| `vulnerabilities`   | Number of open vulnerabilities                  |
| `license_risks`     | Number of components with risky licenses        |
| `license_conflicts` | Number of project license conflicts             |
| `sensitive_risks`   | Number of open sensitive information risks      |
| `json`              | Full [structured report](#json-report)          |

If the scan or an API call fails, only `result` (`FAILED`) is set and the other outputs are empty, so check `json != ''` before using the report.

The Action also writes a job summary (result, counts, and report link) and adds up to 20 annotations per category, most severe vulnerabilities and sensitive information risks first. Blocking findings are errors when `enforce_policy` is `true`; everything else is a warning. GitHub displays at most 10 error and 10 warning annotations per step, so use the `json` output for the full list.

### Using the Report in Later Steps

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

For complete examples, see [.github/workflows/pull-request.yml](.github/workflows/pull-request.yml) (a PR gate that blocks merges) and [.github/workflows/warden.yml](.github/workflows/warden.yml) (a self scan in review mode, with a manual trigger and a DingTalk notification).

## Failure Policy

The result is `FAILED` if **any** of these is true:

- a vulnerability's severity is at or above `fail_on_severity`;
- `fail_on_license_conflict` is `true` and there is at least one license conflict;
- `fail_on_license_risk` is `true` and at least one component license is flagged as risky;
- a sensitive information risk's severity is at or above `fail_on_sensitive_severity`.

Severity levels, from lowest to highest:

| Input value | Yuanxi vulnerability rank | Yuanxi sensitive information rank |
| ----------- | ------------------------- | --------------------------------- |
| `warning`   | 警告                      | `Warn`                            |
| `low`       | 低危                      | `Low`                             |
| `medium`    | 中危                      | `Medium`                          |
| `high`      | 高危                      | `High`                            |
| `critical`  | 严重                      | `Urgent`                          |

`fail_on_severity` and `fail_on_sensitive_severity` accept any column, case-insensitively. `none` turns off failures for that category. Findings with an empty or unrecognized rank, including the sensitive information rank `Unknown`, never block.

The defaults block `high` and `critical` vulnerabilities and sensitive information risks, and any license conflict. Risky component licenses are reported but don't block.

Yuanxi currently rates most hardcoded credentials, such as private keys, access keys, and tokens, as `Medium`, so with the default `high` they're reported without blocking. To block them, set `fail_on_sensitive_severity: medium`, as this repository's own workflows do.

`enforce_policy` only decides what happens to the job, not the result:

| `enforce_policy` | Policy result  | Job outcome                          |
| ---------------- | -------------- | ------------------------------------ |
| `true`           | `FAILED`       | Step fails                           |
| `false`          | `FAILED`       | Step passes; findings are warnings   |
| any              | scan/API error | Step fails, and `result` is `FAILED` |

Use `enforce_policy: true` for pull request gates. Use `false` for scheduled or informational scans.

## JSON Report

Both the `json` output and `warden --json` produce the same versioned report:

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

`details` keeps every field Yuanxi returns, including new ones that are not listed here. The one exception is matched content of sensitive information risks (`evidence`, `evidenceText`, and `highLightLineList` in `sensitiveInfo`), which Warden drops so leaked secrets stay out of logs, outputs, and artifacts. Each sensitive information risk has `id`, `subject`, `type`, `rank`, and `status`, and may have `detectTime`, `remark`, and `sensitiveInfo` with `ruleCode` and `filePath`.

Schema `1.1` added the `sensitiveRisks` and `blockingSensitiveRisks` fields to `summary` and `details`.

## CLI

You need Node.js 24 or later. The CLI doesn't depend on GitHub, so you can run it on your own machine or in any CI system.

### Install

```bash
git clone https://github.com/oss-infra/warden-action.git
```

`dist/cli/index.js` is a self-contained bundle, so it runs without `pnpm install`:

```bash
node warden-action/dist/cli/index.js --help
```

To call it as `warden` from any directory, add an alias to your shell profile:

```bash
alias warden="node $HOME/path/to/warden-action/dist/cli/index.js"
```

To run from source, run `pnpm install` and then `pnpm warden` inside `warden-action`. pnpm runs scripts from the package directory, so `pnpm warden` scans `warden-action` itself unless you pass `--repository` and `--branch`.

### Provide the Token

The CLI reads the token from `--token`, `WARDEN_TOKEN`, or `YUANXI_TOKEN`, in that order, and loads `.env` from the current directory. Prefer an environment variable to `--token` so the token stays out of your shell history:

```bash
export YUANXI_TOKEN=your-token
```

If you put the token in a `.env` file, make sure that file is git-ignored.

### Scan a Local Project

Run `warden` inside a Git checkout. It scans `remote.origin.url` on the current branch:

```bash
cd ~/code/my-project
warden
```

Yuanxi clones the repository itself, so:

- Push the branch first. Uncommitted and unpushed changes are not scanned.
- The repository must be public on GitHub or Gitee. SSH remotes (`git@github.com:owner/repo.git`) work as well as HTTPS URLs.
- In a detached HEAD (common in CI checkouts), there is no current branch, so pass `--branch`.

To scan a public repository without a local checkout, pass both `--repository` and `--branch`:

```bash
warden --repository https://github.com/example/project --branch main
```

### Options and Exit Codes

Pass options to override the defaults:

```bash
warden \
  --repository https://github.com/example/project \
  --branch main \
  --scan-type security \
  --fail-on-severity critical \
  --json
```

CLI options mirror the Action inputs in kebab-case (`fail_on_severity` becomes `--fail-on-severity`), except that `--debug` is a flag without a value. The CLI also has `--json` (print the report to stdout) and `--help`. Without `--json`, it prints one line per finding, most severe first, followed by a summary of the scanned categories. Findings that fail the policy start with `[blocking]`. Progress, retry, and debug logs go to stderr, so stdout stays machine-readable.

| Exit code | Meaning                                             |
| --------- | --------------------------------------------------- |
| `0`       | Policy passed                                       |
| `1`       | Policy failed                                       |
| `2`       | Configuration, network, API, scan, or timeout error |

The CLI has no `enforce_policy`. To report findings without failing a script, treat exit code `1` as success:

```bash
warden --json > warden-report.json || [ $? -eq 1 ]
jq '.result, .summary' warden-report.json
```

## Security Notes

- Yuanxi requires the token as a URL query parameter. The Action registers it as a secret so GitHub masks it in logs, and `debug` output redacts it. Don't turn on HTTP tracing (such as `NODE_DEBUG=http`) in CI.
- Each API request times out after 60 seconds. Status checks and result queries are retried up to twice after a network error, HTTP 429, or a 5xx response. Submitting a scan is never retried, so a flaky network can't start a second scan. `timeout_seconds` limits how long to wait for the scan and its reports. A timed-out scan is not cancelled on Yuanxi.
- Sensitive information findings in logs, annotations, and reports name the file and detection rule, but never include the matched content.

## Development

```bash
git clone git@github.com:oss-infra/warden-action.git
cd warden-action
pnpm install
pnpm check        # typecheck + test + build
```

No CI workflow runs `pnpm check`, so run it before opening a pull request. The PR workflow uses `pull_request_target` and runs the Action from the base commit, so a pull request's own changes to the Action are not exercised by its checks.

| Path                    | Responsibility                                         |
| ----------------------- | ------------------------------------------------------ |
| `src/action.ts`         | GitHub Action entry: inputs, annotations, outputs      |
| `src/cli.ts`            | CLI entry: options, Git defaults, exit codes           |
| `src/config.ts`         | Input validation and normalization into `ScanConfig`   |
| `src/github-context.ts` | Scan target resolution from GitHub event payloads      |
| `src/run.ts`            | Wires the API client, scanner, and policy together     |
| `src/scanner.ts`        | Scan lifecycle: create, wait for reports, paginate     |
| `src/api-client.ts`     | Yuanxi HTTP client, retries, errors, debug redaction   |
| `src/policy.ts`         | Severity thresholds and pass/fail evaluation           |
| `src/format.ts`         | Findings, summary, and the structured JSON report      |
| `src/types.ts`          | Yuanxi API and internal types                          |
| `scripts/batch-scan.mjs`| Batch-scans repositories from a GitHub org CSV export  |

`dist/index.js` (Action) and `dist/cli/index.js` (CLI) are committed bundles. Run `pnpm build` and commit `dist/` after any change under `src/`.

## References

- [Yuanxi security analysis platform](https://cybersec.antgroup.com/)
- [YASA Engine](https://github.com/antgroup/YASA-Engine)
