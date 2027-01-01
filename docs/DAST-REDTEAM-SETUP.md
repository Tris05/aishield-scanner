# AIShield optional DAST and runtime LLM tests

## OWASP ZAP Baseline DAST

Only scan a running web/API deployment that you are authorized to test.

1. Set the component input `enable-dast: true` in `.gitlab-ci.yml`. GitLab has to know about the job before it can read the config file.
2. In `aishield.config`:

   ```
   AISECURITY_DAST_TARGET_URL=https://staging.example.com
   AISECURITY_DAST_ALLOWED_HOSTS=staging.example.com
   ```

Set `AISECURITY_DAST_ALLOW_PRIVATE_TARGET=true` only for an isolated private staging environment.

The URL must use HTTPS, must not contain credentials/query/fragment, and its hostname must exactly match the comma-separated allowlist. Non-public addresses are blocked unless the private-target opt-in is set; link-local, multicast and unspecified addresses remain blocked. ZAP Baseline is passive and does not run active attacks. The DAST job emits `zap-baseline.json`, `zap-status.json`, and normalized `dast-security.json`. It fails on operational errors or findings at/above the configured `AISECURITY_FAIL_ON` threshold. DAST runs as a separate job; the main scan job waits for it and merges its findings into `report.json`.

The endpoint must already be running and reachable from the GitLab runner. `AISECURITY_REPOSITORY_URL` is the Git source URL and is not a DAST target.

## Live prompt-injection tests

See [LLM-RED-TEAMING.md](LLM-RED-TEAMING.md).

## Validation limits

The local patch checks include Python compilation, unit tests, YAML parsing, embedded Bash syntax, and a synthetic ZAP-report normalization smoke test. They do not verify live ZAP connectivity, target behavior, GitLab's remote component lint, or a live LLM endpoint. Run those checks in a controlled staging pipeline before publishing a release.
