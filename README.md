# AIShield Scanner

A GitLab CI/CD component that scans AI and LLM projects for security problems. It focuses on prompt injection, and sends the report to the [AIShield Dashboard](https://github.com/Tris05/aishield-dashboard), where fixes can be generated and reviewed.

## Features

| Area | What is checked |
|---|---|
| **Prompt injection in code** | Follows user input, web pages, files and retrieved documents into system prompts. Follows model output into shell commands, SQL, HTML, file paths, URLs and `eval`. Python is traced across files; JavaScript/TypeScript usually within one function. |
| **Prompt injection, live** (opt-in) | Attacks your app's model, or a running app, with 16 cases: private-data leaks, system-prompt extraction, cancelled rules, instructions hidden in documents, unwanted tool calls, unsafe HTML. |
| **LLM design** | Secrets in system prompts, retrieval without an access filter, model-selected functions, endless agent loops, risky MCP tools |
| **Code** | Semgrep, Bandit and AIShield's own rules |
| **Dependencies and licences** | OSV-Scanner, Trivy, SBOM |
| **Secrets** | Gitleaks, detect-secrets, Trivy |
| **Infrastructure files** | Dockerfile, Terraform, Kubernetes and similar, through Trivy |
| **Models and datasets** | Unsafe model files (ModelScan); personal data and leakage in CSV, TSV and JSONL |
| **Running web app** (opt-in) | Passive OWASP ZAP scan |

Every finding has a severity, file and line where they apply, and a recommendation. Duplicates from different tools are merged. Reports are written as JSON, SARIF and Markdown.

## Setup

You need a GitLab.com account and a running [AIShield Dashboard](https://github.com/Tris05/aishield-dashboard) backend that GitLab's runners can reach over HTTPS (`localhost` does not work). To try the scanner without a dashboard, skip step 3 and set `upload-required: false` in step 4.

### 1. Publish the scanner (once)

1. In GitLab, create a project from this repository: **New project → Import project → Repository by URL**. Name it `aishield-scanner`.
2. Create a version tag such as `0.2.0` (without a `v`) in that GitLab project: **Code → Tags → New tag**.
3. Wait for the tag's pipeline. It runs the tests, builds the engine image, scans it and creates a release. The image must then be listed under **Deploy → Container registry** as `engine:0.2.0`.

Optional: to list the component in the CI/CD Catalog, turn on **Settings → General → Visibility, project features, permissions → CI/CD Catalog project** before you create the tag. The project then also needs a description.

### 2. Allow other projects to use it

- **Public scanner project:** nothing to do.
- **Private scanner project:** in the scanner project, open **Settings → CI/CD → Job token permissions** and add the project you want to scan to the allowlist. Whoever runs that project's pipeline needs at least the Reporter role in the scanner project.

### 3. Add the variables to the project you want to scan

**Settings → CI/CD → Variables**, all of them **masked**:

| Variable | Needed for | Value |
|---|---|---|
| `AISECURITY_DASHBOARD_URL` | Report upload | Address of the dashboard **backend**, e.g. `https://api.example.com` |
| `AISECURITY_UPLOAD_TOKEN` | Report upload | Same value as `AISHIELD_INGEST_TOKEN` in the backend |
| `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` or `GEMINI_API_KEY` | Live model tests | Key of the provider your app uses |
| `AISECURITY_REPOSITORY_TOKEN` | Scanning another, private repository | Read-only token |

A variable marked **protected** is only available on protected branches and tags. Leave that off if feature branches should be scanned.

### 4. Add the component to that project's `.gitlab-ci.yml`

```yaml
include:
  - component: $CI_SERVER_FQDN/<your-group>/aishield-scanner/ai-security@0.2.0
    inputs:
      engine-image: registry.gitlab.com/<your-group>/aishield-scanner/engine
      enable-redteam: true   # live model tests; your provider may charge for them
```

- Use a version tag after `@`. It also selects the engine image, so a branch name does not work.
- The job runs in the `test` stage. If your file has its own `stages:` list without `test`, add `stage: <one of your stages>` under `inputs`.

### 5. Run it

Push a commit. The job is called `ai-security:scan`. Its log prints the dashboard link, and the full reports are in the job's artifacts under `aishield-reports/`.

## Common options

All inputs are described in [templates/ai-security.yml](templates/ai-security.yml).

| Input | Default | Effect |
|---|---|---|
| `fail-on` | `none` | Fail the job from this severity: `critical`, `high`, `medium`, `low` or `info` |
| `upload-required` | `true` | Fail the job if the report cannot be uploaded |
| `branch` | pushed commit | Scan another branch of this project |
| `repository-url` | this project | Scan another repository on github.com or gitlab.com |
| `enable-redteam` | `false` | Live prompt-injection tests |
| `llm-model`, `llm-provider` | found in the code | Choose the model to test |
| `llm-target-url`, `llm-allowed-hosts` | empty | Test a running app instead of the model |
| `llm-max-requests` | `60` | Upper limit on live test requests (at most 200) |
| `enable-dast`, `dast-target-url`, `dast-allowed-hosts` | off | ZAP scan of a running test deployment |

A scanned project can set scan preferences, such as `AISECURITY_FAIL_ON=high`, in a `.config` file. It cannot enable live tests or choose hosts there. CI/CD variables win over inputs, and inputs win over `.config`.

**More:** [live tests and your own test cases](docs/LLM-RED-TEAMING.md) · [ZAP scan](docs/DAST-REDTEAM-SETUP.md) · [coverage and limits](docs/PHASE2-COVERAGE.md)

## Troubleshooting

| Problem | Likely cause |
|---|---|
| Component not found | Wrong path or tag, or no access to a private scanner project (step 2) |
| Image cannot be pulled | The tag's pipeline did not build the image, `engine-image` is wrong, or the project is not on the allowlist (step 2) |
| Upload is not configured or fails | Variables missing or protected (step 3), or the backend is not reachable from GitLab |
| Live tests "not fully configured" | API key missing, or the model was not recognized: set `llm-provider` and `llm-model` |
| Scan execution "INCOMPLETE" | A scanner failed or was skipped. The coverage findings in the report say which one |

## Development

```bash
pip install -r requirements.txt
python -m unittest discover -s tests -v
python -m aishield.benchmark
AISECURITY_REPO=examples/vulnerable-llm-project python -m aishield.pipeline
docker build -t aishield-engine:dev .
```

Scanners that are not installed locally are reported as coverage gaps.

## Limits

- A clean report does not prove that a project is secure. Tracing can miss data that passes through a database, a queue, callbacks or a framework's own machinery.
- Scanned code is parsed, never executed. Only one repository is scanned per run.
- Never put tokens or API keys in repository files or component inputs.
