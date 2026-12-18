# LocalVT — Local AI Link Security Scanner

Check any URL against open-source phishing/malware feeds, RDAP domain age, TLS certificates, and HTML form checks—then summarize the result locally with **Llama 3.2 (3.2B)** via Ollama. Nothing you scan is sent to third-party SaaS scanners.

## Checks Performed
1. **DNS & TLS**: Resolves the hostname (`socket`) and verifies the X.509 certificate chain via `certifi`.
2. **Authoritative RDAP**: Looks up registration date, domain age, and registrar via IANA RDAP bootstrap (`data.iana.org/rdap/dns.json`) and registry endpoints (`.ch`/`.li` supported).
3. **8 Open-Source Threat Feeds**:
   - OpenPhish Community Feed
   - Phishing.Database Active Domains
   - URLhaus Domains (Curben mirror)
   - Phishing Filter (PhishTank + OpenPhish mirror)
   - Phishing Army Extended
   - Stamparm Blackbook C2
   - StevenBlack Hosts
   - Cloudflare Security DNS (`1.1.1.2` DoH)
4. **Page & Form Inspection**: Fetches HTML with `httpx`, flags `<input type="password">` forms (especially forms posting to a different domain), hidden iframes, obfuscated JS, executable download links, anti-bot gates, and malware-distribution indicators.
5. **Local AI Synthesis**: Sends all collected signals to `llama3.2:latest` (`3.2B`, `Q4_K_M`) via Ollama (`localhost:11434`) for a plain-English summary and safety verdict, bounded by deterministic risk caps.

## Setup
```bash
git clone https://github.com/shashankhegde555-debug/localvt-link-checker.git
cd localvt-link-checker
pip install -r requirements.txt
ollama pull llama3.2
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000`.
