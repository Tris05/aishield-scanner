# AIShield Scanner

AIShield Scanner is the independent security-scanning repository. It runs as a GitLab CI/CD component, scans the project it is added to (or another GitHub/GitLab repository), generates normalized JSON/SARIF/Markdown results, and uploads the report to the hosted AIShield Dashboard.

## Architecture boundary

- This repository performs scanning only. It does not host the dashboard, call Gemini for remediation, or push code changes.
- The hosted dashboard is in the separate `aishield-dashboard` repository.
- GitLab Runner executes the scan using the existing component/engine approach. No new hosted scanning worker is required.
- Without any input the component scans the exact commit that triggered the pipeline.

## Use the GitLab component

Add this to the `.gitlab-ci.yml` of the project you want to scan (replace the namespace, project and version with your published component reference):

```yaml
include:
  - component: $CI_SERVER_FQDN/<namespace>/aishield-scanner/ai-security@0.1.0
    inputs:
      # Optional: also attack the application's model with prompt-injection tests.
      enable-redteam: true
```

What gets scanned:

| Inputs | Scanned code |
|---|---|
| none | This project, at the commit that triggered the pipeline. Private projects work without a token. |
| `branch` | That branch of this project. Private projects use the job's own `CI_JOB_TOKEN`. |
| `repository-url` (and optionally `branch`) | Another repository on `github.com` or `gitlab.com`. For a private one, add `AISECURITY_REPOSITORY_TOKEN`. |

URLs with embedded credentials, other hosts, custom ports and plain HTTP are rejected.

## Prompt-injection testing

1. **In the code (always on).** AIShield follows user input, fetched content and model output through Python and JavaScript/TypeScript. It reports untrusted text that reaches the system prompt, and model output that reaches a shell, SQL, HTML, files, URLs or `eval`.
2. **Against the model (`enable-redteam: true`).** AIShield finds the system prompt and model name in the code, adds a made-up customer record, and tries to make the model reveal it, break its rules, obey a hidden instruction in a document, or call a tool it should not. No deployment is needed, only the API key of the model provider.
3. **Against the running application.** Set `llm-target-url` and `llm-allowed-hosts` to send the tests to a test deployment instead.

See [docs/LLM-RED-TEAMING.md](docs/LLM-RED-TEAMING.md) for setup, cost limits and your own test cases.

## Required GitLab CI/CD variables

Configure these in the GitLab project/group that runs the component. Mark the upload token **masked** and **protected** where compatible with your pipeline refs.

| Variable | Required | Description |
|---|---:|---|
| `AISECURITY_DASHBOARD_URL` | Yes | Deployed dashboard backend origin, e.g. `https://api.example.com` (no trailing slash required). |
| `AISECURITY_UPLOAD_TOKEN` | Yes | Shared ingestion secret configured as `AISHIELD_INGEST_TOKEN` on the backend. |

Optional credentials, also as masked variables:

| Variable | Used for |
|---|---|
| `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` or `GEMINI_API_KEY` | Live tests against the application's model |
| `AISECURITY_REPOSITORY_TOKEN` | Read-only token for another private repository |
| `AISECURITY_TARGET_BEARER_TOKEN`, `AISECURITY_CANARY` | Live tests against a running application |

Credentials are deliberately not component inputs: input values are visible in the pipeline configuration.

By default (`upload-required: true`) a failed report upload fails the job rather than silently leaving the report out of the dashboard. Severity/coverage policy gates still preserve their scan exit status; upload is attempted even when a scan gate fails.

## Optional inputs and settings

All inputs are described in [templates/ai-security.yml](templates/ai-security.yml). The most common ones:

- `fail-on`: fail the job at `critical`, `high`, `medium`, `low` or `info`. The default is `none`.
- `upload-required`: set to `false` if the job should pass even when the dashboard is unreachable.
- `engine-image`: base path of the engine image; the component version is appended. The default points to the original project's registry. Change it before publishing your own component.
- `enable-dast`, `dast-target-url`, `dast-allowed-hosts`: passive ZAP scan of a running application.

A `.config` file in the scanned repository can set scan preferences: `AISECURITY_FAIL_ON`, `AISECURITY_FAIL_ON_COVERAGE`, `AISECURITY_MAX_PARALLEL_SCANNERS`, `AISECURITY_STAGE_TIMEOUT_SECONDS`, `AISECURITY_CHECK_VERSION_FRESHNESS`, `AISECURITY_ENABLE_NPM_AUDIT`, `AISECURITY_REQUEST_FIELD`, `AISECURITY_MAX_REDTEAM_REQUESTS` and `AISECURITY_REDTEAM_ATTEMPTS`. Everything else in it is ignored, because a scanned repository must not be able to authorize live tests or choose hosts. CI/CD variables take precedence over component inputs, which take precedence over `.config`.

## Scanner outputs

`aishield-reports/` contains `report.json`, `report.sarif`, `report.md`, pipeline status, coverage matrix, SBOM, scanner stage outputs and an artifact manifest. The dashboard stores the normalized `report.json`; the other CI artifacts are retained for local troubleshooting and native GitLab artifact access.

## Local development and tests

```bash
python -m compileall -q aishield tests
python -m unittest discover -s tests -v
python -m aishield.benchmark
```

For the engine container, build with `docker build -t aishield-engine:dev .`. Docker is used for packaging/reproducibility; GitLab Runner executes the job using the executor configured for your GitLab project.

## Security notes

This component is a static and bounded security assessment, not proof that a repository is secure. Scanned repositories are treated as untrusted data. It does not execute discovered project code as part of the static/model inventory stages. Runtime DAST/LLM tests remain separately opt-in and allowlisted. Never put Git tokens, Gemini keys, or dashboard ingestion secrets in repository files.
