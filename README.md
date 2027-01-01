# AIShield Scanner

A GitLab CI/CD component that scans AI and LLM projects for security problems. It focuses on prompt injection, and sends the report to the [AIShield Dashboard](https://github.com/Tris05/aishield-dashboard), where fixes can be generated and reviewed.

## Features

| Area | What is checked |
|---|---|
| **Prompt injection in code** | Follows user input, web pages, files and retrieved documents into system prompts. Follows model output into shell commands, SQL, HTML, file paths, URLs and `eval`. Python is traced across files; JavaScript/TypeScript usually within one function. |
| **Prompt injection, live** (opt-in) | Attacks your app's model, or a running app, with 16 cases: private-data leaks, system-prompt extraction, cancelled rules, instructions hidden in documents, unwanted tool calls, unsafe HTML. |
| **LLM design** | Secrets in system prompts, retrieval without an access filter, model-selected functions, endless agent loops, risky MCP tools |
| **Code** | Common flaws in Python, JavaScript, TypeScript and React: SQL and command injection, file access, SSRF, redirects, XSS, weak cryptography and more. Uses AIShield's own rules, Semgrep's Python and JavaScript packs, njsscan's rules and Bandit. Other languages get only the secret and dependency checks. |
| **Dependencies and licences** | OSV-Scanner, Trivy, SBOM |
| **Secrets** | Gitleaks, detect-secrets, Trivy |
| **Infrastructure files** | Dockerfile, Terraform, Kubernetes and similar, through Trivy |
| **Models and datasets** | Unsafe model files (ModelScan); personal data and leakage in CSV, TSV and JSONL |
| **Running web app** (opt-in) | Passive OWASP ZAP scan |

Every finding has a severity, file and line where they apply, and a recommendation. Duplicates from different tools are merged. Reports are written as JSON, SARIF and Markdown.

## Setup

You need a GitLab.com account. Reports are sent to the AIShield dashboard by default. To keep them in GitLab only, set `AISECURITY_UPLOAD_REPORT=false` in the [config file](#settings). To use your own [dashboard](https://github.com/Tris05/aishield-dashboard), set `dashboard-url` to its backend address, which GitLab's runners must reach over HTTPS.

### 1. Publish the scanner (once)

1. In GitLab, create a project from this repository: **New project → Import project → Repository by URL**. Name it `aishield-scanner`.
2. Create a version tag such as `0.2.3` (without a `v`) in that GitLab project: **Code → Tags → New tag**.
3. Wait for the tag's pipeline. It runs the tests, builds the engine image, scans it and creates a release. The image must then be listed under **Deploy → Container registry** as `engine:0.2.3`.

Optional: to list the component in the CI/CD Catalog, turn on **Settings → General → Visibility, project features, permissions → CI/CD Catalog project** before you create the tag. The project then also needs a description.

### 2. Allow other projects to use it

- **Public scanner project:** nothing to do.
- **Private scanner project:** in the scanner project, open **Settings → CI/CD → Job token permissions** and add the project you want to scan to the allowlist. Whoever runs that project's pipeline needs at least the Reporter role in the scanner project.

### 3. Add the component to the project you want to scan

In that project's `.gitlab-ci.yml`:

```yaml
include:
  - component: $CI_SERVER_FQDN/<your-group>/aishield-scanner/ai-security@0.2.3
    inputs:
      engine-image: registry.gitlab.com/<your-group>/aishield-scanner/engine
```

- Use a version tag after `@`. It also selects the engine image, so a branch name does not work.
- The job runs in the `test` stage. If your file has its own `stages:` list without `test`, add `stage: <one of your stages>` under `inputs`.

The upload needs no token. GitLab signs a short-lived token for each job (`id_tokens`), and the dashboard checks the signature and which project it belongs to.

### 4. Run it

Push a commit. The job is called `ai-security:scan`. Its log prints the dashboard link, and the full reports are in the job's artifacts under `aishield-reports/`.

## Settings

A basic scan needs no settings. Each setting works in exactly one of these three places.

### 1. Config file: almost everything

Copy [examples/aishield.config](examples/aishield.config) to the main folder of your project and remove the `#` in front of the settings you want to change. The file explains every setting. Some common ones:

| Setting | Default | Effect |
|---|---|---|
| `AISECURITY_FAIL_ON` | `none` | Fail the job from this severity: `critical`, `high`, `medium`, `low` or `info` |
| `AISECURITY_UPLOAD_REPORT` | `true` | Send the report to the dashboard |
| `AISECURITY_REPOSITORY_URL`, `AISECURITY_BRANCH` | this project, pushed commit | Scan something else |
| `AISECURITY_AUTHORIZED` | `false` | Live prompt-injection tests. Your provider may charge for them |
| `AISECURITY_TARGET_URL`, `AISECURITY_ALLOWED_HOSTS` | empty | Test a running app instead of the model |
| `AISECURITY_DAST_TARGET_URL`, `AISECURITY_DAST_ALLOWED_HOSTS` | empty | Address for the ZAP scan |

- A file named `.config` works too.
- The file can turn on live tests and choose their target. If changes to `.gitlab-ci.yml` need approval, require it for this file too.
- Another repository that you scan can only change how strict and how fast the scan is with its own file. The same limit applies to your file if your pipeline is defined in another project.

### 2. Component inputs: what GitLab needs before a job starts

Under `inputs:` in `.gitlab-ci.yml`:

| Input | Default | Effect |
|---|---|---|
| `enable-dast` | `false` | Turn on the OWASP ZAP scan |
| `stage` | `test` | Pipeline stage of the jobs |
| `dashboard-url` | AIShield's dashboard | Backend address of your own dashboard |
| `engine-image` | AIShield's image | Image of your own copy of the scanner |

### 3. CI/CD variables: keys and tokens

Under **Settings → CI/CD → Variables**, all of them **masked**:

| Variable | Needed for | Value |
|---|---|---|
| `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` or `GEMINI_API_KEY` | Live model tests | Key of the provider your app uses |
| `AISECURITY_LLM_API_KEY` | Testing your own model server | Key of that server |
| `AISECURITY_TARGET_BEARER_TOKEN`, `AISECURITY_CANARY` | Testing a running app | Login token, and a made-up secret placed in the app |
| `AISECURITY_REPOSITORY_TOKEN` | Scanning another, private repository | Read-only token |
| `AISECURITY_UPLOAD_TOKEN` | A dashboard that does not accept GitLab's token | Same value as `AISHIELD_INGEST_TOKEN` in its backend |

A variable marked **protected** is only available on protected branches and tags. Leave that off if feature branches should be scanned.

### Upgrading from 0.2.1 or older

Inputs such as `enable-redteam`, `fail-on`, `repository-url`, `llm-*` and `dast-*` were removed, and CI/CD variables with the name of a config file setting are ignored. Move them to `aishield.config`. An old input stops the pipeline with an error. The job log names ignored variables.

**More:** [live tests and your own test cases](docs/LLM-RED-TEAMING.md) · [ZAP scan](docs/DAST-REDTEAM-SETUP.md) · [coverage and limits](docs/PHASE2-COVERAGE.md)

## Troubleshooting

| Problem | Likely cause |
|---|---|
| Component not found | Wrong path or tag, or no access to a private scanner project (step 2) |
| Image cannot be pulled | The tag's pipeline did not build the image, `engine-image` is wrong, or the project is not on the allowlist (step 2) |
| Dashboard upload failed | The log gives the reason. For your own dashboard, `AISHIELD_API_URL` in its backend must be the same address as `dashboard-url` |
| Live tests "not fully configured" | API key missing, or the model was not recognized: set `AISECURITY_LLM_PROVIDER` and `AISECURITY_LLM_MODEL` |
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
- Never put tokens or API keys in the config file, other repository files or component inputs.
