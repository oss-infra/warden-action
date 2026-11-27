#!/usr/bin/env node

import { execFileSync } from "node:child_process";
import dotenv from "dotenv";
import { buildConfig } from "./config";
import { findingGroups, structuredReport, summary } from "./format";
import { run } from "./run";

dotenv.config({ quiet: true });

interface CliOption {
  name: string;
  /** Value placeholder; options without one are boolean flags. */
  value?: string;
  description: string;
}

// Single source for both the help text and argument parsing.
const OPTIONS: readonly CliOption[] = [
  {
    name: "token",
    value: "<token>",
    description: "Yuanxi token (or WARDEN_TOKEN/YUANXI_TOKEN)",
  },
  {
    name: "repository",
    value: "<url>",
    description: "Git URL (defaults to git remote origin)",
  },
  {
    name: "branch",
    value: "<name>",
    description: "Branch (defaults to current git branch)",
  },
  {
    name: "project-name",
    value: "<name>",
    description: "Stable project name, at most 30 characters",
  },
  {
    name: "scan-type",
    value: "<type>",
    description: "security, licenses, sensitive, or all (default: all)",
  },
  {
    name: "fail-on-severity",
    value: "<level>",
    description: "warning, low, medium, high, critical, none (default: high)",
  },
  {
    name: "fail-on-license-conflict",
    value: "<bool>",
    description: "default: true",
  },
  {
    name: "fail-on-license-risk",
    value: "<bool>",
    description: "default: false",
  },
  {
    name: "fail-on-sensitive-severity",
    value: "<level>",
    description: "same levels as --fail-on-severity (default: high)",
  },
  { name: "timeout-seconds", value: "<number>", description: "default: 1200" },
  {
    name: "poll-interval-seconds",
    value: "<number>",
    description: "default: 10",
  },
  { name: "api-base-url", value: "<url>", description: "Yuanxi API origin" },
  { name: "debug", description: "Log request details with secrets redacted" },
  { name: "json", description: "Print machine-readable JSON" },
  { name: "help", description: "Show help" },
];

const usage = ({ name, value }: CliOption) =>
  value ? `--${name} ${value}` : `--${name}`;
const usageWidth = Math.max(...OPTIONS.map((option) => usage(option).length));

export const HELP = [
  "warden - run a Yuanxi repository scan",
  "",
  "Usage:",
  "  warden [options]",
  "",
  "Options:",
  ...OPTIONS.map(
    (option) => `  ${usage(option).padEnd(usageWidth)}  ${option.description}`,
  ),
  "",
].join("\n");

type Arguments = Record<string, string | boolean>;
const OPTIONS_BY_FLAG: ReadonlyMap<string, CliOption> = new Map(
  OPTIONS.map((option) => [`--${option.name}`, option]),
);

export function parseArgs(argv: readonly string[]): Arguments {
  const args: Arguments = {};
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === undefined) break;
    if (!argument.startsWith("--"))
      throw new Error(`Unexpected argument: ${argument}`);
    const option = OPTIONS_BY_FLAG.get(argument);
    if (!option) throw new Error(`Unknown option: ${argument}`);
    if (!option.value) {
      args[option.name] = true;
      continue;
    }
    const value = argv[index + 1];
    if (!value || value.startsWith("--"))
      throw new Error(`Missing value for ${argument}`);
    args[option.name] = value;
    index += 1;
  }
  return args;
}

function gitValue(...args: string[]): string {
  try {
    return execFileSync("git", args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    return "";
  }
}

function stringArgument(args: Arguments, name: string): string | undefined {
  const value = args[name];
  return typeof value === "string" ? value : undefined;
}

export async function main(
  argv: readonly string[] = process.argv.slice(2),
): Promise<number> {
  const args = parseArgs(argv);
  if (args["help"]) {
    process.stdout.write(HELP);
    return 0;
  }
  const config = buildConfig({
    token:
      stringArgument(args, "token") ||
      process.env.WARDEN_TOKEN ||
      process.env.YUANXI_TOKEN,
    repository:
      stringArgument(args, "repository") ||
      gitValue("config", "--get", "remote.origin.url"),
    branch:
      stringArgument(args, "branch") || gitValue("branch", "--show-current"),
    projectName: stringArgument(args, "project-name"),
    scanType: stringArgument(args, "scan-type"),
    failOnSeverity: stringArgument(args, "fail-on-severity"),
    failOnLicenseConflict: stringArgument(args, "fail-on-license-conflict"),
    failOnLicenseRisk: stringArgument(args, "fail-on-license-risk"),
    failOnSensitiveSeverity: stringArgument(args, "fail-on-sensitive-severity"),
    timeoutSeconds: stringArgument(args, "timeout-seconds"),
    pollIntervalSeconds: stringArgument(args, "poll-interval-seconds"),
    baseUrl: stringArgument(args, "api-base-url"),
    debug: args["debug"] === true,
  });
  const { results, policy } = await run(config, {
    onStatus: (status) => console.error(`Scan status: ${status}`),
    onDebug: (message) => console.error(`[debug] ${message}`),
    onRetry: (message) => console.error(message),
  });
  if (args["json"]) {
    process.stdout.write(
      `${JSON.stringify(structuredReport(config, results, policy), null, 2)}\n`,
    );
  } else {
    const findings = findingGroups(config, results, policy)
      .flat()
      .map(({ message, blocking }) =>
        blocking ? `[blocking] ${message}` : message,
      );
    console.log([...findings, summary(config, results, policy)].join("\n"));
  }
  return policy.failed ? 1 : 0;
}

if (require.main === module) {
  main()
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error: unknown) => {
      console.error(
        `warden: ${error instanceof Error ? error.message : String(error)}`,
      );
      process.exitCode = 2;
    });
}
