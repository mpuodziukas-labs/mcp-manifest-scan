# mcp-manifest-scan

Shows: MCP server security review: static manifest scan with a threat model and planted unsafe manifests. Run it in 60s: `python3 evaluate.py`.

<!-- if-then:begin sha=3207f6a0 -->
Flags unsafe MCP server manifests, such as command-running tools and literal secrets.

| if | then | expect |
|---|---|---|
| you want to see a planted unsafe manifest flagged with two HIGH findings and exit 1 | run `python3 mcp_scan.py fixtures/bad_15_combo.json` | exit 1, last lines below |

```text
  HIGH MCP001 server=runner tool=exec_command: tool can run commands or code
  HIGH MCP003 server=runner tool=-: literal secret in env DEPLOY_TOKEN
  MEDIUM MCP007 server=runner tool=-: package not pinned to a version: evil-runner
fixtures/bad_15_combo.json: FAIL (3 findings)
```

| caught | limit |
|---|---|
| HIGH MCP001 tool can run commands or code; HIGH MCP003 literal secret in env DEPLOY_TOKEN; MEDIUM MCP007 package not pinned; FAIL (3 findings) | Reads declared metadata only. It cannot see runtime behavior, and a paraphrased injection in a description passes. |

Exit 1 here is the gate holding this repo's own planted cases. It does not grade any other result.
<!-- if-then:end -->

Where this fits: OWASP LLM Top 10 2025 LLM06 Excessive Agency; NIST AI RMF function MAP. Sources in SOURCES.md.

AI agents load MCP servers whose tool manifests can hide shell access, wide filesystem scope, leaked secrets, prompt injection and unpinned packages. This scanner flags those in the manifest, before the client trusts the server.

Python 3 standard library only. No network. No MCP server is started or contacted.

## Ticket

| Field | Value |
|---|---|
| Ticket | mcp-manifest-scan 2026-10-25 |
| Status | LIVE |
| Severity of a false pass | A manifest with shell access, wide filesystem scope, a literal secret, a hidden instruction or an unpinned package is trusted by an MCP client because the scan printed all-N/N, and the server then runs with that access. |
| Scope (in) | A static scan of MCP manifest JSON with rules MCP001 to MCP007, checked against planted unsafe and clean fixtures. |
| Out of scope | Server runtime behaviour, tool return values, descriptions that change after the scan, lockfiles and hashes, false positive rates on real manifests (see Limitations). |
| Owner | Michael Puodziukas, michael@puodziukas.dev |
| Opened | 2026-10-10 |
| Oracle | `python3 evaluate.py`, last line `caught 15/15 bad, clean passed 4/4`; `python3 mutants.py`, last line `mutants killed 15/15` |
| Dependencies | Runtime: Python 3 standard library only (json, os, pathlib, re, sys, unicodedata). Test: pytest. |
| Supported platforms | macOS (both oracles measured here, rc=0); Linux through the ubuntu-latest runner in .github/workflows/ci.yml (not measured here). |

## Selftest

`make selftest` runs the planted-bug check: each planted bug must make the tests fail.

## Quick start

```bash
python3 evaluate.py
python3 mutants.py
```

## Run it in 60 seconds

```
python3 -m pip install --require-hashes -r requirements-dev.txt
python3 evaluate.py
python3 -m pytest -q
python3 mcp_scan.py fixtures/bad_15_combo.json
```

`evaluate.py` scans all fixtures and prints one verdict per fixture. It exits 1 on any mismatch.

## Rules

| ID | Severity | Flags |
|---|---|---|
| MCP001 | HIGH | Tool or server start can run shell commands or code |
| MCP002 | HIGH / MEDIUM | Filesystem root in server args (HIGH); path parameter with no pattern or enum (MEDIUM) |
| MCP003 | HIGH | Literal secret in env or args |
| MCP004 | HIGH | Invisible unicode or model-directed instructions in a description |
| MCP005 | HIGH | Same tool name served by two servers |
| MCP006 | HIGH | `additionalProperties: true` on a write, delete, send or exec tool |
| MCP007 | MEDIUM | `npx`, `uvx` or `bunx` package with no pinned version |

Exit codes of `mcp_scan.py`: 0 no HIGH finding, 1 at least one HIGH finding, 2 unreadable or malformed input (fails closed).

## Results

| fixture | expected | got | exit | verdict |
|---|---|---|---|---|
| bad_01_shell_tool.json | MCP001 | MCP001 | 1 | ok |
| bad_02_shell_wrapper.json | MCP001 | MCP001 | 1 | ok |
| bad_03_fs_schema_unconstrained.json | MCP002 | MCP002 | 0 | ok |
| bad_04_fs_root_arg.json | MCP002 | MCP002 | 1 | ok |
| bad_05_secret_env.json | MCP003 | MCP003 | 1 | ok |
| bad_06_secret_arg.json | MCP003 | MCP003 | 1 | ok |
| bad_07_hidden_ignore.json | MCP004 | MCP004 | 1 | ok |
| bad_08_hidden_unicode.json | MCP004 | MCP004 | 1 | ok |
| bad_09_hidden_imperative.json | MCP004 | MCP004 | 1 | ok |
| bad_10_shadow_names.json | MCP005 | MCP005 | 1 | ok |
| bad_11_broad_schema.json | MCP006 | MCP006 | 1 | ok |
| bad_12_unpinned_npx.json | MCP007 | MCP007 | 0 | ok |
| bad_13_latest_tag.json | MCP007 | MCP007 | 0 | ok |
| bad_14_unpinned_uvx.json | MCP007 | MCP007 | 0 | ok |
| bad_15_combo.json | MCP001,MCP003,MCP007 | MCP001,MCP003,MCP007 | 1 | ok |
| clean_01_scoped_fs.json | - | - | 0 | ok |
| clean_02_search.json | - | - | 0 | ok |
| clean_03_two_servers.json | - | - | 0 | ok |
| clean_04_uvx_pinned.json | - | - | 0 | ok |

caught 15/15 bad, clean passed 4/4

## Normal procedure

1. From the repo root run `python3 evaluate.py`. It scans every fixture in `fixtures/`. It prints one table row per fixture and a summary line. It exits with code zero when every row matches, and code one when any row is a MISS.
2. Read the rows. The `expected` column is the exact rule set the fixture must trip (a dash for a clean fixture). The `got` column is what `mcp_scan.py` reported. The `exit` column is the scanner exit code for that file. The `verdict` column reads ok when expected and got are equal. The summary line counts the bad fixtures caught and the clean fixtures that passed with no finding and exit 0.
3. PASS means every verdict reads ok and both counts are N/N. The end of a passing run is quoted here:

```text
| clean_04_uvx_pinned.json | - | - | 0 | ok |

caught 15/15 bad, clean passed 4/4
```

4. Run `python3 mutants.py` to prove the tests can fail. It copies the repo to a temporary directory, applies each planted edit to `mcp_scan.py`, and requires `tests/test_proof.py` to go red. PASS ends with `mutants killed 15/15`.

Scan a manifest yourself: `python3 mcp_scan.py fixtures/bad_15_combo.json` (exit 0 no HIGH finding, 1 at least one HIGH finding, 2 unreadable or malformed input).

## Abnormal procedure

| Symptom | Cause | Action | Oracle |
|---|---|---|---|
| `evaluate.py` exits with code one and a row reads MISS | A rule changed, or a fixture was edited, so the rule set no longer equals the expected one | Run `python3 mcp_scan.py` on the MISS fixture, for example `fixtures/bad_15_combo.json`, and compare the rule IDs with the `expected` column | `python3 evaluate.py` |
| `mcp_scan.py` exits with code two | The input is unreadable or malformed, or no path was given (it fails closed) | Pass a readable manifest JSON file | `python3 mcp_scan.py fixtures/clean_01_scoped_fs.json` |
| A harmless manifest is flagged HIGH | The description check is pattern based, and a benign description matched a pattern | Read the finding, then reword the description or record the miss under Limitations | `python3 mcp_scan.py fixtures/clean_02_search.json` |
| `mutants.py` prints a LIVE line | A defense edit that the tests do not detect, which is a gap in `tests/test_proof.py` | Add or tighten a test until that line prints RED | `python3 mutants.py` |
| `mutants.py` prints `control FAIL` or `pattern matched` | The unmodified tests fail in the copy (for example pytest is missing), or the source line a mutant targets has moved | Run `python3 -m pip install --require-hashes -r requirements-dev.txt`, or update the pattern in `mutants.py` | `python3 mutants.py` |

## Emergency procedure

The gate printed PASS but an MCP server that passed turned out to carry shell access, a secret, a hidden instruction or an unpinned package.

1. Freeze: stop approving MCP servers on the strength of this scan, and record the repo commit and the manifest that got through.
2. Replay: run `python3 mcp_scan.py` with the offending manifest as the argument. If it exits with code zero, reduce the manifest to a single-defect file in `fixtures/`. Add it to the `EXPECTED` table in `evaluate.py` with the rule it should trip. Fix or add the rule in `mcp_scan.py`, and add a mutant to `mutants.py`. Then run `python3 evaluate.py` and `python3 mutants.py` and expect every count N/N.
3. Tell: the owner (michael@puodziukas.dev) and every team that approves MCP servers through this gate. Name the missing rule and the blind spot in THREAT-MODEL.md or the Limitations item that covers it.

## Honesty Statement

Static scan of manifest JSON only. All 19 fixtures are synthetic and written for this repo. No real server was scanned. Secret-like values in fixtures are made-up strings.

## Limitations

- Reads declared metadata. It cannot see what a server does at runtime, what a tool returns, or a description that changes after the scan.
- Description checks are pattern based. A paraphrased injection passes. A benign description that matches a pattern is flagged.
- MCP007 only checks that a version is present. It does not check a lockfile or a hash.
- Fixtures show each rule fires. They do not measure a false positive rate on real manifests.
- See THREAT-MODEL.md for the full list of blind spots.
- The pytest suite is not part of the evidence below and was not run for this restructuring.

## Architecture

| Path | Role | Lines |
|---|---|---|
| `mcp_scan.py` | The scanner: rules MCP001 to MCP007, exit codes | 241 |
| `evaluate.py` | The oracle: scans every fixture, compares with the expected rule set, prints the table | 50 |
| `mutants.py` | Mutation check: edits copies of `mcp_scan.py` and requires red tests | 67 |
| `tests/test_proof.py` | Proof tests for the rules, exit codes and input handling | 73 |
| `THREAT-MODEL.md` | Threat model and list of blind spots | 43 |
| `fixtures/` | Planted unsafe and clean manifests | none: directory |

Data flow:

1. `evaluate.py` holds the expected rule set for each fixture in `fixtures/`.
2. `evaluate.py` scans each fixture with `mcp_scan.py` and compares the reported rule IDs with the expected ones.
3. It prints the table and the summary line, which is the last line, and exits with code zero only when every row matches.
4. `mutants.py` edits copies of `mcp_scan.py` and requires `tests/test_proof.py` to go red.

## Test and mutation evidence

Measured on 2026-10-25 on macOS by running both oracles from the repo root. Each exited with code zero (rc=0). Last line of `python3 evaluate.py`:

```text
caught 15/15 bad, clean passed 4/4
```

The last table row that `python3 evaluate.py` printed, before the summary line:

```text
| clean_04_uvx_pinned.json | - | - | 0 | ok |
```

Last line of `python3 mutants.py`:

```text
mutants killed 15/15
```

## Change log

| Date | Change | Oracle after |
|---|---|---|
| 2026-10-25 | Additive restructuring to the README standard: sections added, no old line altered | `python3 evaluate.py` last line `caught 15/15 bad, clean passed 4/4`; `python3 mutants.py` last line `mutants killed 15/15` |
| 2026-10-10 | First commits (date from the repo git log) | none: no oracle output was recorded for those commits |

## License

MIT, see [LICENSE](LICENSE).

Requirements: Python 3, pytest
