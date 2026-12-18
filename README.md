# LocalVT — Private URL Safety Checker

Check any link against phishing feeds, without sending it to a scanning service.

Paste a URL: only the hostname goes to Cloudflare DNS (`1.1.1.2` DoH) and authoritative RDAP servers, while your machine fetches the page directly and runs **Llama 3.2 (3.2B)** via Ollama to write the plain-English summary. Scores and verdicts are rule-based and reproducible.

- **Live Hosted Demo**: https://localvt-link-checker.vercel.app *(runs all 8 lists/lookups, RDAP, and deterministic rules; Ollama summaries run locally or when `OLLAMA_URL` is configured).*

## Privacy & Architecture

- **What leaves your machine**:
  - The **hostname** is queried against Cloudflare Security DNS (`1.1.1.2` DoH) and authoritative RDAP servers (via the IANA RDAP bootstrap).
  - The 7 blocklists are downloaded directly from their upstream mirrors and cached locally for 6 hours (24 hours for IANA RDAP bootstrap).
  - The full URL path and query string are **never** sent to third-party SaaS scanners (such as VirusTotal).
- **What runs on your machine**:
  - System DNS resolution (`socket`) and TLS X.509 certificate verification against Mozilla roots (`certifi`).
  - Direct static HTTP/HTML fetch (`httpx`) with SSRF protection (blocking private, loopback, link-local, and reserved IPs on the initial host and every redirect hop) and a 1 MB response read cap.
  - Local `llama3.2:latest` (`3.2B`) inference on `http://localhost:11434` to write a plain-English summary (with untrusted page text isolated in delimiters to guard against prompt injection).

## Checks Performed

1. **Network & TLS**: Resolves the hostname (`socket`) and verifies the X.509 certificate chain via `certifi`.
2. **Authoritative RDAP & Public Suffixes**: Extracts the registrable domain using the offline Public Suffix List (`tldextract` / PSL) and queries RDAP for registration date, age, and registrar. Shared hosting suffixes (such as `github.io`, `pages.dev`, `vercel.app`, `netlify.app`) are flagged as shared platforms rather than attributing the platform's registration age to a subdomain.
3. **8 Lists and Lookups**:
   - OpenPhish Community Feed
   - Phishing.Database Active Domains
   - URLhaus Domains (Curben mirror)
   - Phishing Filter (mirrors PhishTank + OpenPhish, so indicator counts overlap)
   - Phishing Army Extended
   - Stamparm Blackbook C2
   - StevenBlack Hosts (primarily ads/trackers; treated as a weak penalty rather than a hard malicious flag)
   - Cloudflare Security DNS (`1.1.1.2` DoH)
4. **Page & Form Inspection**: Fetches HTML statically (up to 1 MB), flags `<input type="password">` forms (especially cross-domain form targets), hidden iframes, obfuscated JS, executable download links, anti-bot gates, and word-boundary risk keywords.
5. **Deterministic Scoring + Local AI Summary**:
   - Scores (`0–100`) and verdicts (`No red flags found` for `>= 75`, `Suspicious` for `40–74`, `Malicious` for `< 40`) are computed strictly by deterministic rules so results are reproducible.
   - `llama3.2:latest` writes the plain-English description and supplementary reasons when Ollama is online. When Ollama is offline (or in hosted demo mode), deterministic rules and feed checks still operate normally.

## Limits

- Does not execute downloaded files or run a headless browser sandbox—inspection is static HTTP and HTML only.
- Does not bypass login walls or anti-bot CAPTCHA interstitials, though it flags the gate itself.
- Community blocklists lag behind brand-new phishing URLs by hours, unlike commercial multi-AV aggregators.
- The 3.2B local model writes summaries only and can miss nuance in unfamiliar languages; scores and verdicts come strictly from deterministic rules.
- Public endpoints apply an in-memory rate limit (15 scans per 60s per client IP).

## Setup

```bash
git clone https://github.com/shashankhegde555-debug/localvt-link-checker.git
cd localvt-link-checker
pip install -r requirements.txt
ollama pull llama3.2
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000`.

### Deploying on Vercel

The repository includes `vercel.json` configured for FastAPI (`app.py`, `maxDuration: 60`). In cloud deployments, blocklist caches are stored in `/tmp/localvt_cache`. Optionally set `OLLAMA_URL` in Vercel environment variables if you expose a remote/tunneled Ollama endpoint.
