# AIShield optional DAST and runtime LLM tests

## OWASP ZAP Baseline DAST

Set these component inputs only when the repository has a running web/API deployment you are authorized to test:

- `enable-dast: true`
- `dast-target-url: https://staging.example.com`
- `dast-allowed-hosts: staging.example.com`
- `dast-allow-private-target: true` only for an isolated private staging environment; otherwise leave false.

The URL must use HTTPS, must not contain credentials/query/fragment, and its hostname must exactly match the comma-separated allowlist. Non-public addresses are blocked unless the private-target opt-in is set; link-local, multicast and unspecified addresses remain blocked. ZAP Baseline is passive and does not run active attacks. The DAST job emits `zap-baseline.json`, `zap-status.json`, and normalized `dast-security.json`. It fails on operational errors or findings at/above the configured `fail-on` threshold. DAST runs as a separate job; the main scan job waits for it and merges its findings into `report.json`.

The endpoint must already be running and reachable from the GitLab runner. `repository-url` is the Git source URL and is not a DAST target.

## Live prompt-injection tests

See [LLM-RED-TEAMING.md](LLM-RED-TEAMING.md).

## Validation limits

The local patch checks include Python compilation, unit tests, YAML parsing, embedded Bash syntax, and a synthetic ZAP-report normalization smoke test. They do not verify live ZAP connectivity, target behavior, GitLab's remote component lint, or a live LLM endpoint. Run those checks in a controlled staging pipeline before publishing a release.
