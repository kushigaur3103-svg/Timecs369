# TimeCodeSecurity (`timecs`) v5.2.2

Deterministic Python SAST, Reachable SCA, Secrets, and Container/IaC Security Scanner.

> **No `pip install` needed:** Run `timecs` directly inside your own **GitHub Actions runner** (zero code leaves your repo, native **OASIS SARIF 2.1.0** alerts in the GitHub Security tab) or try the **Zero-Login Live Demo** (`/dashboard`).

---

## What's New in v5.2.2

- **Open Redirect (`CWE-601`):** Detects unvalidated `headers["Location"]` assignments and links findings to the real taint source and variable flow.
- **Path Traversal (`CWE-22`):** Supports multi-argument `Path()` resolution and requires a trailing directory separator on `startswith` path prefix guards (including `str()` and `os.fspath()` wrappers).
- **Class-State Taint (`CWE-89`):** Resolves `self.<method>()` and `cls.<method>()` calls and aligns bound receiver parameters for inter-method SQL injection tracking.

## What's New in v5.2.1

- **Python Vendor Secret Detection (`CWE-798`):** Strict vendor-prefixed tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`, `sk_live_`, `AKIA`, `xox[baprs]-`, `glpat-`) are now detected in `.py` files regardless of variable name.
- **Cross-File Sink Deduplication:** Collapses duplicate cross-file findings whose `SINK` matches an existing single-file finding on the same file, line, and CWE family, while keeping the cross-file `flow_trace`.

## What's New in v5.2.0

- **Opt-In Local OSV Advisory Cache (`timecs update-db`):** Download latest PyPI CVEs from Google OSV / PyPA Advisory DB (CC-BY 4.0) into a compact local cache (`~/.timecs/cve_cache.json`, ~1.7 MB) with `--status` and `--clear`. Regular `timecs scan` stays offline by default.
- **Integrity Guards & Stale-DB Hint:** Verifies download `Content-Length`, rejects corrupted archives, guards against sudden >10% cache shrinkage, and hints when a local cache is older than 30 days.
- **`uv.lock` SCA Support:** Added `uv.lock` lockfile parsing alongside `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `package.json`, and `package-lock.json`.
- **Higher SCA Recall & Accurate Gates:** Added deterministic CVSS v3.0/v3.1 base-score fallback parsing and expanded PyPI-to-import namespace mappings (`tensorflow-gpu`, `apache-airflow`, `apache-superset`, `opentelemetry-*`, `jaraco-*`, `opencv-python`, and more).

---

## What's New in v5.0.3

- **Precision & False Positive Hardening:**
  - **CWE-287 (Auth Guard):** Eliminated false positives on status strings (`unavailable`, `present`) and `_source` metadata fields while preserving real credential checks.
  - **CWE-522 (AST-Scoped Auth Check):** Replaced global call-scope matching with strict AST function/module scoping, fixing cross-function leakage and Windows drive-letter path (`C:\`) bugs.
  - **CWE-798 (PEM Regex Guard):** Distinguished regex pattern definitions containing `-----BEGIN` from actual hardcoded PEM private keys.
  - **CWE-78 (Asyncio Guard):** Excluded `asyncio.run(...)` from cross-file OS command injection sinks while keeping `subprocess.run` and `asyncio.create_subprocess_shell` active.
- **Enterprise Quality Gates & Debt Baseline:**
  - Freeze existing findings with `--write-baseline .tcs-baseline.json` and fail CI only on new vulnerabilities with `--baseline`.
  - Custom severity gates via `--fail-on high` or `--fail-on critical:0,high:5` (or `.tcs.yaml`).
- **Snyk-Style SCA Upgrade Plan & Python 3.11-3.15 Support:** Grouped `SCA UPGRADE PLAN` output with pre-built binary wheels.
- **Offline Terminal Guide:** Run `timecs guide` (or `timecs guide --section baseline`) anytime without leaving your terminal.

---

## 1. Zero-Install GitHub Action

Add `.github/workflows/timecs.yml` to your repository:

```yaml
name: TimeCodeSecurity Scan
on: [push, pull_request]

permissions:
  security-events: write
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Code
        uses: actions/checkout@v4

      - name: Run TimeCodeSecurity
        uses: kushigaur3103-svg/Timecs@v5.0.3
        with:
          path: "."
          sarif-file: "timecs.sarif"

      - name: Upload SARIF to GitHub Security Tab
        uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: "timecs.sarif"
2. Proven Benchmarks
Benchmark / Target	Result	Notes
Sentry (~3,000 files)	268 findings	39 fewer alerts than GitHub CodeQL (307) on the same repo
Apache Airflow (~2,500 files)	130 findings (44.5s, 505 MB RSS)	Matches Semgrep OSS (~130) with zero crashes
Home Assistant (10,659 files)	0 dropped files	100% file coverage via self-healing parser pool
Zero-FN Core Suite	552 / 552 (FP=0, FN=0)	46 CWEs at 100% precision & recall + 20/20 Cross-File Taint
Enterprise Regression Suite	98 / 98 Passed (5/5 GREEN)	Verified via scripts/run_all_checks.py
3. Core Architecture
Cross-File Python Deep Taint Engine (SAST):

Builds a repository-wide call graph (CrossEngine) with zero-copy AST tree reuse and 
𝑂
(
1
)
O(1) suffix module indexing.

Traces user input across files, class methods, Django signals, and Celery tasks to dangerous sinks. Automatically suppresses findings when a valid sanitizer sits on the path (CrossSanitizers).

Reachable SCA (Smart Dependency Scanner):

Scans poetry.lock, pyproject.toml, and lockfiles against OSV.dev vulnerability data.

Checks whether your production code actually imports and uses the vulnerable library. Dormant/unused dependencies are held back under the clean-default policy.

Secrets & Credential Scanner:

219+ signature and entropy rules to catch exposed API keys, tokens, and hardcoded passwords across source code, .env, and config files.

Container, IaC & Pipeline Integrity:

Pure Python standard-library parsers for Dockerfiles, YAML manifests, and GitHub Actions (unpinned base images, mutable @v4 tags / CWE-1357 / CWE-353).

HTML Templates & Optional JS/TS Polyglot:

Scans Jinja2/Django templates for XSS (CWE-79) and SSTI (CWE-1336). Optional Tree-sitter support for JS/TS/React (dangerouslySetInnerHTML, innerHTML, eval).

Hardware-Aware Adaptive Runtime:

Runs safely on low-RAM laptops (<900 MB free RAM triggers 350-file wave mode) and scales across multi-core cloud runners automatically.

4. Quickstart & CLI Reference
Installation
Bash
git clone [https://github.com/kushigaur3103-svg/Timecs.git](https://github.com/kushigaur3103-svg/Timecs.git)
cd Timecs
pip install -e .

# Optional: JS/TS/React polyglot support
pip install tree-sitter tree-sitter-javascript tree-sitter-typescript
Common Commands
Command	Action	Disk Impact
timecs scan .	Full SAST, SCA, Secrets & IaC scan	Read-only
timecs scan . --fail-on high	CI gate: fail on High/Critical findings	Read-only
timecs scan . --fail-on critical:0,high:5	Custom threshold quality gate	Read-only
timecs scan . --write-baseline .tcs-baseline.json	Freeze existing debt into a baseline file	Writes file
timecs scan . --baseline .tcs-baseline.json	Fail only on NEW vulnerabilities	Read-only
timecs scan . --sarif timecs.sarif	Export OASIS SARIF 2.1.0 report	Writes file
timecs scan . --fix	Preview 7-stage verified AST auto-patches (dry-run)	Read-only
timecs scan . --fix --write	Atomically apply verified AST patches	Modifies files
timecs compare ./src --vs semgrep	Live head-to-head comparison vs Semgrep or Bandit	Read-only
timecs guide	Open offline terminal documentation	Read-only
For full CLI flags and .tcs.yaml policy options, see INSTRUCTIONS_OF_TIMECS.md.

5. Vulnerability Coverage Highlights
CWE	Vulnerability Class	Primary Sinks Monitored	Auto-Fix
CWE-89	SQL Injection	cursor.execute, engine.execute, .raw(), .extra(), RawSQL	Yes (--fix --write)
CWE-78	OS Command Injection	subprocess.run, subprocess.Popen, os.system, os.popen	Yes (--fix --write)
CWE-22	Path Traversal	open, os.remove, shutil.rmtree, pathlib.Path	Yes (--fix --write)
CWE-79	Cross-Site Scripting (XSS)	HttpResponse, Jinja2/Django templates, React dangerouslySetInnerHTML	Detection
CWE-95	Dynamic Code Evaluation	eval, exec, compile, JS Function()	Detection
CWE-502	Insecure Deserialization	pickle.loads, yaml.unsafe_load, yaml.load	Detection
CWE-522 / 798	Hardcoded Secrets & Cleartext Auth	Hardcoded keys, PEM private keys, cleartext HTTP Basic Auth	Masked / Advisory
CWE-327	Broken / Weak Crypto	hashlib.md5, hashlib.sha1 in auth routines	Detection
CWE-1336	Template Injection (SSTI)	jinja2.Template, render_template_string	Detection
CWE-1357 / 353	Supply-Chain Pipeline Tampering	Unpinned GitHub Actions tags (enforces 40-char commit SHA)	Detection
6. Verification & Testing
Bash
# Run core verification & enterprise regression suite (5/5 GREEN)
python scripts/run_all_checks.py

# Run bit-for-bit finding parity check
python benchmark/gates/aa_parity.py

# Run PyGoat differential benchmark
python scripts/compare_pygoat.py
TimeCodeSecurity v5.0.3 · MIT License · Developed by Ayush Gaur


---
