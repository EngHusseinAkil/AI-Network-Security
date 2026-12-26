# Verification record

## Current result: 26 December 2026

Fresh download, new environment from `requirements.txt`, Python 3.11.9 on Windows, `python -m pytest -q`:

**1,111 passed, 4 skipped, 0 failed.**

The 4 skipped tests check one saved CICIDS2017 benchmark run. They need the dataset and trained model, which are not in this repository, and they were not run for this record. `tests/test_cicids2017_split_synthetic.py` runs the same split, sampling and metrics code on small made-up data. It does not confirm the published benchmark numbers.

GitHub also runs the full suite on Linux and Windows after every push ([workflow](../.github/workflows/tests.yml)). The same 4 tests are skipped there.

What changed since October:

- The train/test overlap check always reported 0 without measuring it. It now compares the rows that were written. The benchmark was not rerun after this change.
- The demo tests build the synthetic demo model themselves instead of expecting a saved one.
- The packet field test now includes the optional IP and MAC addresses, and a new test limits that record to those four fields.
- The Random Forest repeatability test allows a difference of 1e-12, because trees running in parallel are added in any order.
- The document tests now check the files in this public repository, and that local links work. They used to expect private reports.

The records below are kept as history.

## 13 October 2026

The original current working tree (including uncommitted development changes) was run with its existing Python environment:

`venv/Scripts/python.exe -m pytest -q`

Result: **1,086 passed, 9 failed, 13 errors**, one warning. Historical reports of 1,063/1,069 passing tests refer to earlier runs and must not be presented as the current full-suite outcome.

Observed issues include a hard-coded former directory in JavaScript source tests, a moved model registry's absolute path, health/readiness assumptions, a rate-limiter concurrency assertion, an outdated packet DTO field assertion, CORS-related health assertions, and exact float equality for parallel Random Forest smoke results. No application behavior was changed to conceal these failures.

The public snapshot excludes local artifacts and old Git objects. The JavaScript source-test path is made repository-relative in this snapshot. Its fresh test outcome is recorded below after execution. Missing saved demo artifacts are deliberate: create a synthetic model using `flask --app wsgi:app demo model` with explicit demo configuration.

No production deployment, real capture, firewall action, or delivery to third parties was exercised by this audit.

### Selected public snapshot

Fresh run after the repository-relative JavaScript test-path correction: **1,098 passed, 10 failed, 0 errors** (`pytest -q --tb=no`, 87.87 seconds). All 13 JavaScript source checks now run successfully.

Four failures require excluded local CICIDS2017 data/artifacts; two require the excluded active demo registry/model; two assume the original complete release-report inventory/title. The remaining failures concern the changed capture DTO field contract and exact float equality in a parallel Random Forest smoke test. These failures remain visible; no tests were removed, skipped, or loosened to produce a green result. Run the full suite to see the current boundary.

No full-suite CI workflow was added because a clean, artifact-free checkout is not yet all-green. The repository is published as a prototype with a reproducibility roadmap.
