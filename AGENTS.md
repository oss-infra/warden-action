# AGENTS.md

GitHub Action + Node.js CLI that runs remote Yuanxi security, license, and sensitive information scans. See [README.md](README.md) for usage, inputs, failure policy, JSON report schema, and the `src/` module map.

## Commands

- `pnpm check` — typecheck + test + build. Run before finishing any change. No CI workflow runs it; [.github/workflows/](.github/workflows/) only run scans.
- `pnpm test` — `tsx --test test/*.test.ts` (Node built-in runner).
- `pnpm build` — `ncc` bundles into `dist/` (Action) and `dist/cli/` (CLI).
- `pnpm warden --help` — run the CLI from source. Needs a real token and network; don't run it just to verify changes.

## Rules

- **`dist/` is committed and is what the Action executes.** After any `src/` change, run `pnpm build` and include the regenerated `dist/` files. The PR workflow uses `pull_request_target` and runs the action from the **base** commit, so a PR's own changes never run in its checks. Don't change it to check out the PR head.
- **Keep `action.ts` thin.** It calls `void main()` on import and can't be unit-tested. Put logic in `config.ts`, `github-context.ts`, `scanner.ts`, `policy.ts`, or `format.ts` and test it there.
- **`@actions/core` and `@actions/github` are ESM-only; this package is CommonJS.** Keep the dynamic `await import(...)` calls in [src/action.ts](src/action.ts). Don't turn them into static imports.
- Relative imports have no extension (`./config`), matching the CommonJS + `NodeNext` setup.
- `tsconfig` enables `exactOptionalPropertyTypes` and `noUncheckedIndexedAccess`. To pass an optional field only when it's set, use a conditional spread (`...(x ? { key: x } : {})`), as in [src/run.ts](src/run.ts).
- Yuanxi returns Chinese values for scans and vulnerabilities (`扫描完成`, `高危`, `已修复`, …), but English ranks (`Urgent` … `Warn`) and numeric statuses (`1`–`9`) for sensitive information risks. Match on them literally and don't translate them in code.
- Query `/vuls/detail` with `riskCategory: "COMPONENT"`; without it the list also contains sensitive information risks. Those come only from `/sensitive-info`, and only from a `READY` report whose `scanJobId` equals the scan's `scanId`. Never read a `FAILED` or `NOT_SCANNED` report, or a timeout, as zero findings ([src/scanner.ts](src/scanner.ts)).
- Matched secret content (`evidence`, `evidenceText`, `highLightLineList`) must never reach reports or logs. The scanner drops it and debug logging redacts it.
- `WardenApiClient` retries read-only requests after network errors, HTTP 429, and 5xx responses. Keep `retry: false` on `createScan`, because a retried request could start a second scan.
- Never log or print the token. It goes in a URL query parameter and gets redacted in [src/api-client.ts](src/api-client.ts). Don't read `.env`, because it holds real credentials.

## Adding or changing an input

Update all of these together:

1. [action.yml](action.yml): the input and its default
2. [src/action.ts](src/action.ts): `core.getInput(...)`
3. [src/cli.ts](src/cli.ts): an entry in `OPTIONS`, which drives both `--help` and argument parsing, and the mapping in `main()`. The flag is the kebab-case form of the input name.
4. [src/config.ts](src/config.ts): `ConfigValues` and validation in `buildConfig`, plus `ScanConfig` in [src/types.ts](src/types.ts)
5. The input tables in **both** [README.md](README.md) and [README_CN.md](README_CN.md). They mirror each other section by section.

Exception: Action-only inputs that control the job outcome, like `enforce_policy`, are parsed in `action.ts` and stay out of `ScanConfig` and the CLI. The CLI uses exit codes for this instead.

Outputs follow the same pattern: `action.yml` → `core.setOutput` → both READMEs. If you change the JSON report shape, bump `schemaVersion` in [src/format.ts](src/format.ts).

## Tests

- Use `node:test` with `node:assert/strict`, one file per module in `test/`, importing from `../src/...`.
- Never hit the network. Inject a fake `ScannerClient`, `fetchImpl`, and `sleep: async () => {}` (see [test/scanner.test.ts](test/scanner.test.ts) and [test/api-client.test.ts](test/api-client.test.ts)). `WardenApiClient` needs the fake `sleep` too, or its retry delays make failure tests slow.
