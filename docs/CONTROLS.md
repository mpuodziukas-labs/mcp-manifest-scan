# Controls

This is a control template, not an operating control. Each row names a NIST control this repo supports and the command that shows it. "Supports" means the repo is evidence toward the control. It does not mean that any system has put the control in place or that the control works there.

<!-- controls:begin sha=987f4aec -->
| framework | control | control title | what this repo does | proving command |
|---|---|---|---|---|
| NIST SP 800-53 Rev 5 | SA-11 | Developer Testing and Evaluation | Checks scanner verdicts on 15 planted bad and 4 clean fixtures match the expected ones. | `python3 evaluate.py` |
| NIST SP 800-53 Rev 5 | SA-11(7) | Verify Scope of Testing and Evaluation | Exits 1 if any mutant survives or fewer than 3 are defined. | `make mutants` |
| NIST SP 800-53 Rev 5 | CM-6 | Configuration Settings | Compiles every tracked python file and confirms SPEC.md exists. | `make check` |
| NIST SSDF (SP 800-218) | PW.8 | Test Executable Code to Identify Vulnerabilities | Runs the Makefile test target steps against the scanner. | `make test` |
<!-- controls:end -->

The OSCAL file [controls/assessment-results.json](controls/assessment-results.json) also holds the 3 SP 800-53 and AI RMF rows. The receipts-to-oscal tool wrote it in OSCAL 1.1.x from one run of each command. It leaves out the CSF 2.0, SSDF and AI 600-1 rows, because the tool reads only SP 800-53 and AI RMF ids. A script writes this page. To change it, edit the row source and rebuild.
