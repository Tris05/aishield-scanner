# AIShield Phase 2: Scanner orchestration and coverage

## Changes in this patch

- `aishield/pipeline.py`: runs metadata and inventory first, then runs independent scanners concurrently with a bounded worker pool and per-stage timeout; captures stage logs; records process and scan status; writes `pipeline-status.json` and `coverage-matrix.json`; preserves the final report/policy gate and opt-in remediation behavior.
- `aishield/common.py`: normalizes findings to schema version 1.1, preserves source scanner identity, and extracts common CVE/CWE/package/version fields when available without requiring every scanner adapter to implement its own parser.
- `aishield/inventory.py`: expands bounded, non-executing technology detection for APIs, LLM providers, vector/RAG components, agents, MCP, and guardrail indicators; emits a capabilities map.
- `aishield/report.py`: deduplicates matching CVE/package/path findings across tools while preserving source scanners/references; includes the coverage matrix and pipeline status in JSON/Markdown/SARIF output; stops dropping the inventory stage report.
- `tests/test_core.py`: adds tests for expanded inventory, cross-tool deduplication, coverage declarations, and inventory report retention.

## Category map and limits

The report matrix describes implemented checks, conditional checks and known gaps. It is intentionally not a promise that every vulnerability can be found.

| Security area | Phase 2 integration status |
|---|---|
| Dependency/package CVEs | Partial: OSV-Scanner, pip-audit, Trivy; npm audit is opt-in and manifest support matters |
| Container/OS CVEs | Partial: Trivy filesystem scanning and the separate engine-image CI scan; scanning arbitrary built application images is not automatic |
| Source-code flaws (SAST) | Partial: Python, JavaScript, TypeScript and React through AIShield's own rules, Semgrep's packs, njsscan's rules and Bandit. General flaws are usually followed within one function. Other languages have no general code rules |
| Secrets | Partial: Gitleaks, detect-secrets and Trivy |
| IaC/CI misconfiguration | Partial: Trivy misconfiguration scanning; provider-specific policies may be missing |
| Unsafe model artifacts | Conditional: ModelScan for supported formats plus bounded hashing/metadata; no model is loaded or executed |
| Dataset privacy/integrity | Conditional and heuristic; only supported formats and bounded samples are inspected |
| LLM prompt injection/jailbreak | Data-flow analysis by default (Python across files, JavaScript/TypeScript through Semgrep, usually within one function). Live tests against the application's model or endpoint are opt-in |
| RAG/agents/tools/MCP | Partial static heuristics; runtime authorization, tenant isolation and retrieval ACLs are not proven |
| AI data leakage/misuse | Partial: dataset pattern checks and opt-in canary tests; not a universal misuse classifier |
| API/web DAST | Opt-in passive ZAP baseline, merged into the report |
| License/provenance | Partial: Trivy license indicators, CycloneDX SBOM and scan metadata; signed attestation verification is not implemented |

## Validation performed

- `python -m compileall -q aishield tests`: passed.
- `python -m unittest discover -s tests -v`: 23 tests passed.
- `python -m aishield.benchmark`: could not be completed using the uploaded source archive because the `examples/vulnerable-demo` and `examples/benign-demo` fixtures were not included in that archive. Run it against the full repository checkout that contains those fixtures.

Live LLM tests and the OWASP ZAP Baseline scan are opt-in. See `DAST-REDTEAM-SETUP.md` for the settings and limitations. ZAP runs in a separate official scanner image to avoid bloating the engine image. The DAST job emits `zap-baseline.json`, `zap-status.json`, and `dast-security.json` artifacts. DAST findings are merged into the scan job’s `report.json`. Live LLM tests are described in `LLM-RED-TEAMING.md`. The root `.gitlab-ci.yml` and `requirements.txt` do not need changes for these integrations.
