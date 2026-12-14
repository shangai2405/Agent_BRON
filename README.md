# Agent_BRON: passive web security scanner

A web application for passive domain security analysis, vulnerability assessment, and compliance mapping.

> **About the name.** Despite "Agent" in the repo name, this is a fixed four-stage pipeline (recon → CVE lookup → threat-graph mapping → compliance scoring), not an LLM agent. No language model makes decisions anywhere in it.

## What it Does

This tool performs a passive scan on any target domain to look up:
1. **Vulnerabilities**: Queries the NVD API to find CVEs that affect the *detected version* of the domain's server software and libraries.
2. **Compliance Alignments**: Maps the vulnerabilities to standard security frameworks like NIST SP 800-53, CIS Controls, and OWASP Top 10.

### How CVEs are matched

Recon reads technologies and, where the site exposes one, their version (for example `Server: nginx/1.20.1`). The lookup in [`agent/cpe.py`](backend/agent/cpe.py) and [`agent/vuln_assessment.py`](backend/agent/vuln_assessment.py) then works like this:

| Recon found | NVD query | Kept CVEs | Shown as |
|---|---|---|---|
| product **and** version | `cpeName=cpe:2.3:a:<vendor>:<product>:<version>` (falls back to `virtualMatchString` if NVD rejects the CPE) | only those whose CPE match criteria, re-checked locally including version ranges, cover that version | **version match** |
| product only | `virtualMatchString=cpe:2.3:a:<vendor>:<product>` | top 10 by CVSS | **possible** |

Earlier versions used `keywordSearch` on the product name and kept the first five hits, which returned CVEs for unrelated versions.

### Safety defaults

* **TLS is verified.** If a site's certificate fails verification, the scan retries without verification so it can still fingerprint the site, and reports `tls_verification_failed` as a finding.
* **Internal targets are refused.** Loopback, private, link-local and cloud-metadata addresses (e.g. `169.254.169.254`) are blocked to prevent SSRF. Set `ALLOW_PRIVATE_TARGETS=1` to scan internal hosts you own. Redirects after the first request are not re-checked.
* **The server binds to `127.0.0.1` with Flask's debugger off.** Use `BRON_HOST` / `FLASK_DEBUG=1` to change that locally.

## Credits: what is and isn't this project's code

* [`bron-source/`](bron-source) is a vendored copy of **[BRON](https://github.com/ALFA-group/BRON)** by the ALFA group at MIT CSAIL (MIT licence, see [`bron-source/LICENSE`](bron-source/LICENSE)). It builds the graph that links ATT&CK, CAPEC, CWE, CVE, D3FEND and Engage data. This project queries that graph; it did not write it.
* [`backend/`](backend) (Flask API, recon and technology classifier, version-aware NVD lookup, Metasploit enrichment, BRON mapping, compliance scoring) and [`frontend/`](frontend) are this project's own code.

---

## File Structure

### Backend Files (`backend/`)
* **[app.py](backend/app.py)**: The main Flask server. It exposes the API endpoints (`/api/analyze` and `/api/health`) and serves the frontend webpage.
* **[agent/recon.py](backend/agent/recon.py)**: Resolves the domain IP address and fingerprints server technologies (like Nginx, Apache, PHP) by scanning response headers and HTML patterns.
* **[agent/cpe.py](backend/agent/cpe.py)**: Builds CPE names and checks whether a CVE's match criteria (including version ranges) cover a detected version.
* **[agent/vuln_assessment.py](backend/agent/vuln_assessment.py)**: Takes the detected technologies and queries the NVD API (concurrently, up to 5 at a time) for CVEs affecting their versions, then adds Metasploit exploit availability.
* **[agent/tech_classifier.py](backend/agent/tech_classifier.py)**: LightGBM classifier that backs up signature matching; trains itself on first run and saves `tech_model.joblib` (not committed).
* **[agent/bron_mapper.py](backend/agent/bron_mapper.py)**: Maps vulnerabilities (CVEs) to CWEs, CAPECs, and ATT&CK techniques by querying the BRON ArangoDB instance (or uses fallback mappings if offline).
* **[agent/compliance.py](backend/agent/compliance.py)**: Matches vulnerabilities and attack techniques against compliance standards (NIST SP 800-53, CIS Controls, and OWASP Top 10) to calculate compliance scores.

### Frontend Files (`frontend/`)
* **[index.html](frontend/index.html)**: The simple search page structure.
* **[app.js](frontend/app.js)**: Simple JavaScript code that calls the backend API and prints the results in the browser tables.
* **[styles.css](frontend/styles.css)**: Custom basic dark-mode layout.

---

## How to Run

### 1. Configure virtual environment & install requirements
```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Metasploit RPC Setup (required for exploit-enrichment)
The vulnerability assessment stage checks CVEs against Metasploit's exploit module database. This requires a running `msfrpcd` container and a shared password between the backend and Docker Compose.

* Copy the example env files and set the same `MSF_RPC_PASS` value in both:
  ```bash
  cp backend/.env.example backend/.env
  cp bron-source/.env.example bron-source/.env
  ```
  Edit both `.env` files to set `MSF_RPC_PASS` to the same password value. No quotes or spaces around `=`.
* Start the Metasploit RPC container:
  ```bash
  cd bron-source
  docker-compose up -d msfrpc --force-recreate
  docker logs msfrpc
  ```
  Wait for `MSGRPC starting... (NO SSL)` in the logs before continuing.

### 3. Launch Flask server
Ensure your virtual environment is active:
```bash
cd backend
source venv/bin/activate
python3 app.py
```
Open **[http://localhost:5050/](http://localhost:5050/)** in your web browser.

---

## Tests

```bash
cd backend
pip install pytest
python3 -m pytest tests -q
```

The tests in `backend/tests/` run offline: NVD and HTTP calls are mocked. They cover CPE building, version-range matching, the cpeName → virtualMatchString fallback, the SSRF guard and the TLS fallback. `agent/test_recon_ensemble.py` is a separate script that scans live sites.

## Troubleshooting

* `KeyError: 'MSF_RPC_PASS'` → `.env` is missing or Flask was not restarted after editing.
* `MsfRPC: Authentication failed` → password in `backend/.env` doesn't match `bron-source/.env`.
* First scan takes longer than usual because it compiles a cached index map of all Metasploit exploit modules for fast subsequent lookups.

---

## Login Screen

The login screen is a client-side demo gate for local use only. It is not real authentication; do not expose this app to the internet as-is.
