# Source-code rules

Semgrep runs three sets of rules in one pass, without network access:

| Set | Source | Covers |
|---|---|---|
| `rules/ai-security.yml` | AIShield | Prompt injection and model output, plus gaps in the packs: JavaScript SQL injection, unsafe HTML in React, and file access, SSRF and redirects in Python |
| `semgrep` | The rules of Semgrep's `p/python` and `p/javascript` packs, from [semgrep-rules](https://github.com/semgrep/semgrep-rules) at a fixed commit | General flaws, Flask, Django, Express, React |
| `njsscan` | [njsscan](https://github.com/ajinabraham/njsscan) 1.0.2 | Node.js flaws |

`rules/build_packs.py` downloads the last two while the engine image is built, and checks a fixed checksum. They are not part of this repository because they have their own licences: the Semgrep Rules License v1.0, which limits how the rules may be used and passed on, and LGPL-3.0. Read them before you use AIShield for more than study or internal work.

## Run the tests

```bash
python -m pip install -r requirements.txt
python rules/build_packs.py rules/packs
python -m unittest discover -s tests -p "test_source_rules.py"
```

`tests/samples` holds small programs with planted flaws. Each marked line must be reported exactly once, and the safe functions must stay clean.

## Update the packs

Change the commit or version in `rules/build_packs.py` and run it. It prints the new checksum and writes nothing until you enter it. Compare the findings of a real project before you do.

New rules can report old flaws for the first time. Scan a project again before you compare its fixes with a report from an older scanner version.
