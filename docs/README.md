# AIShield GitLab Component

AIShield is a GitLab CI component for scanning AI/ML repositories and applications. It combines dependency and infrastructure checks, static analysis, secret scanning, model/dataset checks, inventory, and optional runtime tests. Its reports describe implemented coverage and known gaps; no scanner guarantees that every vulnerability will be detected.

## Optional runtime security checks

- **Web/API DAST:** opt in to OWASP ZAP Baseline for passive checks against an already-running, explicitly allowlisted staging URL. Set the input `enable-dast`, and `AISECURITY_DAST_TARGET_URL` and `AISECURITY_DAST_ALLOWED_HOSTS` in `aishield.config`.
- **Live prompt-injection tests:** opt in with `AISECURITY_AUTHORIZED=true` in `aishield.config`. By default AIShield tests the application's model with the system prompt found in the code. Set `AISECURITY_TARGET_URL` to test a running application instead, or `AISECURITY_LLM_REDTEAM_MODE=garak` to run NVIDIA Garak.

Runtime scans are disabled by default. Never scan a target without authorization. Use staging deployments and synthetic test data, and store credentials in local `.env` files or masked/protected GitLab CI/CD variables—not in committed YAML.

## LLM red-teaming documentation

Read [LLM-RED-TEAMING.md](LLM-RED-TEAMING.md) for:

- exact `.env` and GitLab CI variable names;
- provider credential names and setup notes;
- Garak target interface compatibility list;
- config file examples;
- behavior on unsupported providers, errors, and timeouts;
- security limits and troubleshooting.

For local development, copy `.env.example` to `.env` and fill only the variables required by the selected mode. `.env` is git-ignored; never commit secrets.

## Example: Garak

In `aishield.config`:

```
AISECURITY_AUTHORIZED=true
AISECURITY_LLM_REDTEAM_MODE=garak
AISECURITY_GARAK_TARGET_TYPE=openai
AISECURITY_GARAK_TARGET_NAME=gpt-4o-mini
AISECURITY_GARAK_PROBES=probes.promptinject,probes.encoding
AISECURITY_GARAK_GENERATIONS=1
```

Add `OPENAI_API_KEY` in GitLab **Settings → CI/CD → Variables** as a masked/protected variable. For another provider, use the credential variable documented for that Garak generator and selected release.

## Example: running application

In `aishield.config`:

```
AISECURITY_AUTHORIZED=true
AISECURITY_TARGET_URL=https://llm-staging.example.com/api/chat
AISECURITY_ALLOWED_HOSTS=llm-staging.example.com
AISECURITY_REQUEST_FIELD=input
```

## Reports

Reports are written to `aishield-reports/`. Runtime red-team output is normalized to `redteam.json`. The separate DAST job writes `dast-security.json`, `zap-status.json`, and the raw ZAP JSON artifact. Garak raw reports are temporary because they can contain prompts and model outputs. Review each stage's status; an error or skipped scanner is not a security pass.

## Development validation

Run unit tests with `python -m unittest discover -s tests -v`. A successful unit-test run does not replace validation in a real GitLab pipeline or a controlled staging deployment.
