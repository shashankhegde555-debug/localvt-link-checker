import asyncio
import json
import re
import socket
import ssl
from pathlib import Path
from typing import Any, AsyncIterator
from urllib.parse import urlparse

import certifi
import httpx
from bs4 import BeautifulSoup
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

from intel import (
    IS_VERCEL,
    OLLAMA_BASE_URL,
    check_cloudflare_security_dns,
    check_ollama_health,
    check_rdap_domain,
    extract_registrable_domain,
    feed_store,
)

app = FastAPI(title="LocalVT Link Checker")

OLLAMA_URL = f"{OLLAMA_BASE_URL}/api/generate"
OLLAMA_MODEL = "llama3.2:latest"
OLLAMA_PARAMS = "3.2B (Q4_K_M)"

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".pw", ".cc", ".buzz",
    ".click", ".link", ".site", ".online", ".icu", ".cfd", ".sbs", ".vip",
    ".win", ".bid", ".loan", ".work",
}

RISK_KEYWORDS = (
    "tool auto",
    "auto tool",
    "acc garena",
    "cày chay",
    "treo glxh",
    "crack",
    "keygen",
    "cheat",
    "seed phrase",
    "wallet connect",
    "verify your account",
    "account suspended",
    "urgent action required",
)

MALWARE_KEYWORDS = (
    "malwarebazaar",
    "malware sample",
    "ransomware",
    "trojan",
    "infostealer",
    "exploit kit",
    "virus sample",
    "download malware",
    "browse thousands of malware",
)

BOT_GATE_PHRASES = (
    "checking your browser",
    "just a moment",
    "verify you are human",
    "hcaptcha",
    "cf-browser-verification",
    "turnstile",
)

EXECUTABLE_EXTS = (".exe", ".msi", ".apk", ".bat", ".ps1", ".vbs", ".scr")


class ScanRequest(BaseModel):
    url: str


def normalize_url(raw_url: str) -> str:
    url = raw_url.strip()
    if not url:
        raise ValueError("URL cannot be empty.")
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url
    parsed = urlparse(url)
    if not parsed.netloc:
        raise ValueError("Invalid URL format.")
    return url


def check_heuristics(url: str) -> list[str]:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    flags: list[str] = []

    if parsed.scheme != "https":
        flags.append("Uses unencrypted HTTP instead of HTTPS")
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        flags.append("Uses raw IPv4 address instead of a domain name")
    if "xn--" in host:
        flags.append("Contains Punycode (possible homoglyph/IDN spoofing)")
    if "@" in url:
        flags.append("Contains '@' symbol in URL (possible credential/redirect trick)")
    if len(url) > 120:
        flags.append(f"Unusually long URL ({len(url)} characters)")
    if host.count(".") >= 4:
        flags.append("Excessive number of subdomains")

    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            flags.append(f"Uses high-abuse / low-cost TLD ({tld})")
            break

    base_domain = extract_registrable_domain(host)
    sld = base_domain.split(".")[0] if base_domain else ""
    if sld and re.search(r"^[a-z]{1,6}\d{3,}$|^\d{3,}[a-z]{1,6}$", sld):
        flags.append(f"Random/burner alphanumeric domain pattern ({base_domain})")

    return flags


def check_dns(host: str) -> str | None:
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None


def check_ssl(host: str, port: int = 443) -> dict[str, Any]:
    try:
        ctx = ssl.create_default_context(cafile=certifi.where())
        with socket.create_connection((host, port), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                return {
                    "valid": True,
                    "issuer": issuer.get("organizationName") or issuer.get("commonName") or "Unknown",
                    "expires": cert.get("notAfter", "Unknown"),
                }
    except Exception as exc:
        return {"valid": False, "error": str(exc)}


async def fetch_page_info(url: str) -> dict[str, Any]:
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) LinkChecker/1.0"}
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=8.0, verify=certifi.where()) as client:
            resp = await client.get(url, headers=headers)
            content_type = resp.headers.get("content-type", "")
            final_host = (urlparse(str(resp.url)).hostname or "").lower()
            title = ""
            meta_desc = ""
            text_snippet = ""
            dom_signals: dict[str, Any] = {}

            if "text/html" in content_type.lower():
                raw_html_lower = resp.text[:15000].lower()
                soup = BeautifulSoup(resp.text, "html.parser")
                if soup.title and soup.title.string:
                    title = soup.title.string.strip()[:200]
                meta_tag = soup.find("meta", attrs={"name": re.compile(r"^description$", re.I)})
                if meta_tag and meta_tag.get("content"):
                    meta_desc = str(meta_tag["content"]).strip()[:300]

                forms = soup.find_all("form")
                password_inputs = len(soup.find_all("input", attrs={"type": re.compile(r"^password$", re.I)}))
                cross_domain_pw_forms = []
                for form in forms:
                    has_pw = bool(form.find("input", attrs={"type": re.compile(r"^password$", re.I)}))
                    action = str(form.get("action") or "").strip()
                    if has_pw and action.startswith(("http://", "https://")):
                        action_host = (urlparse(action).hostname or "").lower()
                        if action_host and action_host != final_host:
                            cross_domain_pw_forms.append(action_host)

                scripts = soup.find_all("script")
                external_scripts = sum(1 for s in scripts if s.get("src"))
                inline_js = " ".join(s.get_text(" ", strip=True) for s in scripts if not s.get("src"))
                obfuscated_js = bool(re.search(r"(eval\s*\(|atob\s*\(|fromCharCode|\\x[0-9a-fA-F]{2})", inline_js))

                iframes = soup.find_all("iframe")
                hidden_iframes = 0
                for iframe in iframes:
                    style = str(iframe.get("style", "")).lower()
                    if (
                        "display:none" in style.replace(" ", "")
                        or "visibility:hidden" in style.replace(" ", "")
                        or str(iframe.get("width", "")) == "0"
                        or str(iframe.get("height", "")) == "0"
                    ):
                        hidden_iframes += 1

                download_links = [
                    str(a.get("href", ""))
                    for a in soup.find_all("a", href=True)
                    if str(a.get("href", "")).lower().split("?")[0].endswith(EXECUTABLE_EXTS)
                ][:5]

                for tag in soup(["script", "style", "noscript"]):
                    tag.decompose()
                full_text = " ".join(soup.get_text(" ", strip=True).split())
                text_snippet = full_text[:1200]

                combined_lower = f"{title} {meta_desc} {full_text[:3000]}".lower()
                matched_keywords = [kw for kw in RISK_KEYWORDS if kw in combined_lower]
                matched_malware = [kw for kw in MALWARE_KEYWORDS if kw in combined_lower]
                bot_gate = any(
                    phrase in combined_lower or phrase in raw_html_lower for phrase in BOT_GATE_PHRASES
                )

                dom_signals = {
                    "password_input_count": password_inputs,
                    "cross_domain_password_targets": cross_domain_pw_forms[:3],
                    "form_count": len(forms),
                    "iframe_count": len(iframes),
                    "external_script_count": external_scripts,
                    "hidden_iframe_count": hidden_iframes,
                    "obfuscated_js_detected": obfuscated_js,
                    "executable_download_count": len(download_links),
                    "risk_keywords": matched_keywords[:6],
                    "malware_keywords": matched_malware[:6],
                    "bot_gate_detected": bot_gate,
                }

            return {
                "reachable": True,
                "status_code": resp.status_code,
                "final_url": str(resp.url),
                "redirected": str(resp.url) != url,
                "server": resp.headers.get("server", "Unknown"),
                "title": title,
                "meta_description": meta_desc,
                "text_snippet": text_snippet,
                "dom_signals": dom_signals,
            }
    except Exception as exc:
        return {"reachable": False, "error": str(exc), "dom_signals": {}}


def evaluate_risk_guardrails(
    heuristic_flags: list[str],
    ssl_info: dict[str, Any],
    rdap_res: dict[str, Any],
    page_info: dict[str, Any],
    flagged_engines: list[str],
) -> dict[str, Any]:
    """Compute deterministic risk ceilings so sketchy/malicious sites cannot score Safe."""
    if flagged_engines:
        return {
            "max_score": 10,
            "baseline_score": 5,
            "risk_flags": [f"Flagged by threat-intel engine(s): {', '.join(flagged_engines)}"],
        }

    penalty = 0
    risk_flags: list[str] = list(heuristic_flags)
    dom = page_info.get("dom_signals") or {}

    if not ssl_info.get("valid"):
        penalty += 25
        risk_flags.append("Invalid or missing SSL/TLS certificate")

    age_days = rdap_res.get("age_days")
    if isinstance(age_days, int):
        if age_days < 30:
            penalty += 35
            risk_flags.append(f"Newly registered domain ({age_days} days old)")
        elif age_days < 180:
            penalty += 15
            risk_flags.append(f"Relatively young domain ({age_days} days old)")

    for flag in heuristic_flags:
        if "high-abuse" in flag:
            penalty += 15
        elif "Random/burner" in flag:
            penalty += 20
        elif "unencrypted HTTP" in flag or "raw IPv4" in flag or "Punycode" in flag:
            penalty += 25
        else:
            penalty += 10

    cross_targets = dom.get("cross_domain_password_targets") or []
    if cross_targets:
        penalty += 40
        risk_flags.append(f"Password form posts credentials to another domain ({', '.join(cross_targets)})")

    risk_keywords = dom.get("risk_keywords") or []
    if risk_keywords:
        penalty += 25
        risk_flags.append(f"High-risk page keywords detected ({', '.join(risk_keywords[:4])})")

    malware_keywords = dom.get("malware_keywords") or []
    if malware_keywords:
        penalty += 45
        risk_flags.append(
            f"Malware sample / payload distribution indicators ({', '.join(malware_keywords[:3])})"
        )

    if dom.get("bot_gate_detected"):
        penalty += 20
        risk_flags.append("Anti-bot / browser verification gate blocked full content inspection")

    pw_count = int(dom.get("password_input_count") or 0)
    has_domain_or_content_risk = bool(
        heuristic_flags or risk_keywords or malware_keywords or (isinstance(age_days, int) and age_days < 180)
    )
    if pw_count > 0 and has_domain_or_content_risk:
        penalty += 25
        risk_flags.append(
            f"Collects credentials ({pw_count} password input(s)) on an untrusted/young or flagged domain"
        )

    if dom.get("hidden_iframe_count", 0) > 0:
        penalty += 25
        risk_flags.append(f"Hidden iframe(s) detected ({dom['hidden_iframe_count']})")
    if dom.get("obfuscated_js_detected"):
        penalty += 15
        risk_flags.append("Obfuscated JavaScript patterns (eval/atob/hex) detected")
    if dom.get("executable_download_count", 0) > 0:
        penalty += 25
        risk_flags.append("Links directly to executable/installer files")

    baseline_score = max(5, 100 - penalty)
    max_score = baseline_score
    if cross_targets or (pw_count > 0 and has_domain_or_content_risk):
        max_score = min(max_score, 35)
    if malware_keywords:
        max_score = min(max_score, 40)
    if dom.get("bot_gate_detected"):
        max_score = min(max_score, 65)

    return {
        "max_score": max_score,
        "baseline_score": baseline_score,
        "risk_flags": risk_flags,
    }


async def analyze_with_ollama(
    url: str,
    signals: dict[str, Any],
    guardrail: dict[str, Any],
) -> dict[str, Any]:
    max_score = int(guardrail["max_score"])
    risk_flags = guardrail["risk_flags"]

    prompt = f"""You are a strict cybersecurity URL analyst. Analyze the URL, threat-intelligence engines, RDAP domain age, HTML/page signals, and risk findings below.
Be strictly factual: only cite fields present in the Signals JSON. Do NOT ignore credential collection, malware distribution indicators, anti-bot gates, young domains, or burner domain names.

Return ONLY a valid JSON object with these exact keys:
- "safety_score": integer from 0 to {max_score} (cannot exceed {max_score} based on deterministic risk checks)
- "verdict": one of "safe" (>=75), "suspicious" (40-74), or "malicious" (<40)
- "description": a concise 2-3 sentence English description of what this website is and does based on its title, meta description, and text snippet (always provide a non-empty description, translating non-English text to English).
- "reasons": an array of 2 to 4 short factual strings explaining the safety score.

URL: {url}
Deterministic Risk Findings: {risk_flags if risk_flags else "None"}
Signals:
{json.dumps(signals, indent=2)}
"""
    payload = {
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "format": "json",
        "stream": False,
        "keep_alive": "15m",
        "options": {"temperature": 0.1, "num_ctx": 4096, "num_predict": 350},
    }
    try:
        if IS_VERCEL and ("localhost" in OLLAMA_BASE_URL or "127.0.0.1" in OLLAMA_BASE_URL):
            raise RuntimeError("Hosted on Vercel without remote OLLAMA_URL configured")
        async with httpx.AsyncClient(timeout=90.0) as client:
            resp = await client.post(OLLAMA_URL, json=payload)
            resp.raise_for_status()
            raw = resp.json().get("response", "{}")
            data = json.loads(raw)
            ai_score = max(0, min(100, int(data.get("safety_score", guardrail["baseline_score"]))))
            score = min(ai_score, max_score)

            if score >= 75:
                verdict = "safe"
            elif score >= 40:
                verdict = "suspicious"
            else:
                verdict = "malicious"

            ai_reasons = [str(r) for r in data.get("reasons", [])]
            merged_reasons = []
            for item in risk_flags + ai_reasons:
                if item and item not in merged_reasons:
                    merged_reasons.append(item)

            page_data = signals.get("page", {})
            desc = str(data.get("description") or "").strip()
            if not desc:
                desc = page_data.get("meta_description") or page_data.get("title") or "No description available."

            return {
                "ai_available": True,
                "safety_score": score,
                "verdict": verdict,
                "description": desc,
                "reasons": merged_reasons[:4] or ["No suspicious indicators detected."],
            }
    except Exception as exc:
        score = max_score
        verdict = "safe" if score >= 75 else ("suspicious" if score >= 40 else "malicious")
        return {
            "ai_available": False,
            "ai_error": str(exc),
            "safety_score": score,
            "verdict": verdict,
            "description": signals.get("page", {}).get("meta_description")
            or signals.get("page", {}).get("title")
            or "Local AI unavailable; showing deterministic threat-feed and page-check verdict.",
            "reasons": (risk_flags or ["No obvious heuristic red flags detected."])[:4],
        }


def _build_engines(
    url: str,
    host: str,
    cf_dns_res: dict[str, Any],
    guardrail: dict[str, Any] | None = None,
) -> dict[str, Any]:
    feed_results = feed_store.check_feeds(url, host)
    engines = {
        "OpenPhish": feed_results["openphish"],
        "Phishing.Database": feed_results["phishing_database"],
        "URLhaus Domains": feed_results["urlhaus"],
        "Phishing Filter": feed_results["phishing_filter"],
        "Phishing Army": feed_results["phishing_army"],
        "Blackbook C2": feed_results["blackbook"],
        "StevenBlack Hosts": feed_results["stevenblack"],
        "Cloudflare Security DNS": cf_dns_res,
    }
    if guardrail is not None:
        engines["URL & Page Heuristics"] = {
            "flagged": guardrail["max_score"] < 75,
            "detail": (
                f"{len(guardrail['risk_flags'])} risk indicator(s) found"
                if guardrail["risk_flags"]
                else "No suspicious URL or page patterns"
            ),
        }
    return engines


async def run_scan_pipeline(
    url: str,
    emit: Any = None,
) -> dict[str, Any]:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    heuristic_flags = check_heuristics(url)

    await feed_store.ensure_loaded()

    async def step_dns() -> str | None:
        ip = await asyncio.to_thread(check_dns, host)
        if emit:
            await emit({
                "type": "step",
                "stage": "DNS",
                "module": "socket.gethostbyname",
                "detail": f"Host {host} -> IP {ip or 'Unresolved'}",
                "status": "OK" if ip else "WARN",
                "level": "ok" if ip else "warn",
            })
        return ip

    async def step_tls() -> dict[str, Any]:
        ssl_res = (
            await asyncio.to_thread(check_ssl, host)
            if parsed.scheme == "https"
            else {"valid": False, "error": "Not HTTPS"}
        )
        if emit:
            ok = bool(ssl_res.get("valid"))
            await emit({
                "type": "step",
                "stage": "TLS",
                "module": "certifi-x509",
                "detail": f"Valid cert ({ssl_res['issuer']}, exp {ssl_res['expires']})" if ok else (ssl_res.get("error") or "Invalid TLS"),
                "status": "VALID" if ok else "WARN",
                "level": "ok" if ok else "warn",
            })
        return ssl_res

    async def step_rdap() -> dict[str, Any]:
        rdap = await check_rdap_domain(host)
        if emit:
            avail = bool(rdap.get("available"))
            age = rdap.get("age_days")
            st = "INFO" if not avail else ("YOUNG" if isinstance(age, int) and age < 180 else "ESTABLISHED")
            lvl = "warn" if (not avail or (isinstance(age, int) and age < 180)) else "ok"
            await emit({
                "type": "step",
                "stage": "RDAP",
                "module": rdap.get("domain") or host,
                "detail": f"Age: {age}d (created {rdap.get('created_date')}) | Registrar: {rdap.get('registrar')}" if avail else (rdap.get("detail") or "Unavailable"),
                "status": st,
                "level": lvl,
            })
        return rdap

    async def step_feeds() -> dict[str, Any]:
        cf_res = await check_cloudflare_security_dns(host)
        partial_engines = _build_engines(url, host, cf_res, guardrail=None)
        if emit:
            for name, info in partial_engines.items():
                flagged = bool(info.get("flagged"))
                await emit({
                    "type": "step",
                    "stage": "FEEDS",
                    "module": name,
                    "detail": info.get("detail", ""),
                    "status": "FLAGGED" if flagged else "CLEAN",
                    "level": "flag" if flagged else "ok",
                })
        return cf_res

    async def step_page() -> dict[str, Any]:
        page = await fetch_page_info(url)
        if emit:
            dom = page.get("dom_signals") or {}
            pw = dom.get("password_input_count", 0)
            await emit({
                "type": "step",
                "stage": "PAGE",
                "module": "httpx + html-parser",
                "detail": (
                    f"HTTP {page.get('status_code')} | Password inputs: {pw} | Title: {page.get('title') or 'N/A'}"
                    if page.get("reachable")
                    else (page.get("error") or "Unreachable")
                ),
                "status": "OK" if page.get("reachable") else "WARN",
                "level": "ok" if page.get("reachable") else "warn",
            })
        return page

    ip_address, ssl_info, rdap_res, cf_dns_res, page_info = await asyncio.gather(
        step_dns(),
        step_tls(),
        step_rdap(),
        step_feeds(),
        step_page(),
    )

    pre_engines = _build_engines(url, host, cf_dns_res, guardrail=None)
    flagged_engines = [name for name, info in pre_engines.items() if info.get("flagged")]

    guardrail = evaluate_risk_guardrails(
        heuristic_flags=heuristic_flags,
        ssl_info=ssl_info,
        rdap_res=rdap_res,
        page_info=page_info,
        flagged_engines=flagged_engines,
    )
    engines = _build_engines(url, host, cf_dns_res, guardrail=guardrail)

    if emit:
        heur = engines["URL & Page Heuristics"]
        await emit({
            "type": "step",
            "stage": "RULES",
            "module": "URL & Page Heuristics",
            "detail": heur["detail"],
            "status": "FLAGGED" if heur["flagged"] else "CLEAN",
            "level": "flag" if heur["flagged"] else "ok",
        })
        await emit({
            "type": "step",
            "stage": "LLM",
            "module": OLLAMA_MODEL,
            "detail": "Synthesizing verdict and plain-English description locally...",
            "status": "RUNNING",
            "level": "wait",
        })

    signals = {
        "host": host,
        "ip_address": ip_address,
        "ssl": ssl_info,
        "rdap": rdap_res,
        "engines": engines,
        "page": page_info,
    }

    ai_result = await analyze_with_ollama(url, signals, guardrail)
    dom = page_info.get("dom_signals") or {}

    return {
        "url": url,
        "model": OLLAMA_MODEL,
        "model_params": OLLAMA_PARAMS,
        **ai_result,
        "engines": engines,
        "rdap": rdap_res,
        "technical": {
            "host": host,
            "ip_address": ip_address or "Unresolved",
            "ssl": ssl_info,
            "status_code": page_info.get("status_code"),
            "final_url": page_info.get("final_url"),
            "redirected": page_info.get("redirected", False),
            "server": page_info.get("server", "Unknown"),
            "title": page_info.get("title", ""),
            "password_inputs": dom.get("password_input_count", 0),
            "cross_domain_password_targets": dom.get("cross_domain_password_targets", []),
            "heuristic_flags": guardrail["risk_flags"],
        },
    }


@app.on_event("startup")
async def warm_threat_feeds() -> None:
    await feed_store.ensure_loaded()


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(Path(__file__).parent / "index.html")


@app.get("/api/status")
async def api_status() -> dict[str, Any]:
    await feed_store.ensure_loaded()
    ollama = await check_ollama_health(OLLAMA_MODEL)
    sources_meta = feed_store.get_sources_metadata()
    return {
        "model": OLLAMA_MODEL,
        "model_params": OLLAMA_PARAMS,
        "ollama_online": ollama["online"],
        "model_ready": ollama["model_ready"],
        **sources_meta,
    }


@app.post("/api/scan")
async def scan_url(req: ScanRequest) -> dict[str, Any]:
    try:
        url = normalize_url(req.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return await run_scan_pipeline(url)


@app.post("/api/scan/stream")
async def scan_url_stream(req: ScanRequest) -> StreamingResponse:
    try:
        url = normalize_url(req.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()

    async def emit(event: dict[str, Any]) -> None:
        await queue.put(event)

    async def worker() -> None:
        try:
            result = await run_scan_pipeline(url, emit=emit)
            await queue.put({"type": "result", "data": result})
        except Exception as exc:
            await queue.put({"type": "error", "detail": str(exc)})
        finally:
            await queue.put(None)

    async def event_generator() -> AsyncIterator[bytes]:
        task = asyncio.create_task(worker())
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                yield (json.dumps(item) + "\n").encode("utf-8")
        finally:
            if not task.done():
                task.cancel()

    return StreamingResponse(event_generator(), media_type="application/x-ndjson")
