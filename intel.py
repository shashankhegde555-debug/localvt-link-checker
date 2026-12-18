import asyncio
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import tldextract

IS_VERCEL = bool(os.environ.get("VERCEL"))
CACHE_DIR = Path("/tmp/localvt_cache") if IS_VERCEL else (Path(__file__).parent / "cache")
OLLAMA_BASE_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434").rstrip("/")
CACHE_TTL_SECONDS = 6 * 3600  # 6 hours
IANA_TTL_SECONDS = 24 * 3600  # 24 hours

OPENPHISH_URL = "https://openphish.com/feed.txt"
PHISHING_DB_URL = (
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt"
)
STEVENBLACK_URL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
URLHAUS_MIRROR_URL = "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt"
PHISHING_FILTER_URL = "https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt"
PHISHING_ARMY_URL = "https://phishing.army/download/phishing_army_blocklist_extended.txt"
BLACKBOOK_URL = "https://raw.githubusercontent.com/stamparm/blackbook/master/blackbook.txt"

CLOUDFLARE_SEC_DNS = "https://security.cloudflare-dns.com/dns-query"
IANA_RDAP_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
RDAP_BASE_URL = "https://rdap.org/domain"

EXTRA_RDAP_SERVERS = {
    "ch": "https://rdap.nic.ch",
    "li": "https://rdap.nic.ch",
}

_TLD_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    include_psl_private_domains=True,
    cache_dir=None,
)

# Supplement PSL private domains with common shared/free hosting platforms
# whose tenant subdomains should not inherit the platform's domain age.
SHARED_HOSTING_SUFFIXES = frozenset({
    "github.io",
    "pages.dev",
    "vercel.app",
    "herokuapp.com",
    "netlify.app",
    "workers.dev",
    "blogspot.com",
    "appspot.com",
    "s3.amazonaws.com",
    "fly.dev",
    "railway.app",
    "up.railway.app",
    "onrender.com",
    "render.com",
    "firebaseapp.com",
    "web.app",
    "webflow.io",
    "glitch.me",
    "replit.app",
    "azurewebsites.net",
    "cloudfront.net",
    "wordpress.com",
    "wixsite.com",
    "weebly.com",
    "surge.sh",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
})


def extract_registrable_domain(host: str) -> str:
    """Return the registrable domain using an offline Public Suffix List snapshot."""
    clean = (host or "").strip().lower().rstrip(".")
    if not clean:
        return ""
    ext = _TLD_EXTRACTOR(clean)
    return ext.top_domain_under_public_suffix or ""


def _is_shared_hosting_host(clean_host: str, ext: Any) -> bool:
    if getattr(ext, "is_private", False):
        return True
    return any(
        clean_host == suffix or clean_host.endswith(f".{suffix}")
        for suffix in SHARED_HOSTING_SUFFIXES
    )


def _parse_domain_lines(text: str) -> set[str]:
    out: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip().lower()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0] in {"0.0.0.0", "127.0.0.1"}:
            d = parts[1]
        else:
            d = parts[0]
        if d not in {"localhost", "local", "0.0.0.0"} and "." in d:
            out.add(d)
    return out


class ThreatFeedStore:
    """Caches 7 free, open-source threat-intel blocklists locally for fast O(1) lookups."""

    def __init__(self) -> None:
        self.openphish_urls: set[str] = set()
        self.openphish_hosts: set[str] = set()
        self.phishing_db_hosts: set[str] = set()
        self.stevenblack_hosts: set[str] = set()
        self.urlhaus_hosts: set[str] = set()
        self.phishing_filter_hosts: set[str] = set()
        self.phishing_army_hosts: set[str] = set()
        self.blackbook_hosts: set[str] = set()
        self.rdap_tld_map: dict[str, str] = {}
        self._lock = asyncio.Lock()
        self._loaded = False

    def _cache_fresh(self, path: Path, ttl: int = CACHE_TTL_SECONDS) -> bool:
        return path.exists() and (time.time() - path.stat().st_mtime) < ttl

    def _file_updated_iso(self, path: Path) -> str | None:
        if not path.exists():
            return None
        return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    async def _download_if_stale(
        self, client: httpx.AsyncClient, url: str, dest: Path, ttl: int = CACHE_TTL_SECONDS
    ) -> str:
        try:
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        if self._cache_fresh(dest, ttl=ttl):
            return dest.read_text(encoding="utf-8", errors="ignore")
        try:
            resp = await client.get(url, follow_redirects=True, timeout=25.0)
            resp.raise_for_status()
            try:
                dest.write_text(resp.text, encoding="utf-8")
            except OSError:
                pass
            return resp.text
        except Exception:
            if dest.exists():
                return dest.read_text(encoding="utf-8", errors="ignore")
            return ""

    async def ensure_loaded(self) -> None:
        sentinel = CACHE_DIR / "urlhaus.txt"
        if self._loaded and self._cache_fresh(sentinel):
            return
        async with self._lock:
            if self._loaded and self._cache_fresh(sentinel):
                return
            async with httpx.AsyncClient() as client:
                (
                    openphish_txt,
                    phishdb_txt,
                    steven_txt,
                    urlhaus_txt,
                    pfilter_txt,
                    parmy_txt,
                    blackbook_txt,
                    iana_txt,
                ) = await asyncio.gather(
                    self._download_if_stale(client, OPENPHISH_URL, CACHE_DIR / "openphish.txt"),
                    self._download_if_stale(client, PHISHING_DB_URL, CACHE_DIR / "phishing_db.txt"),
                    self._download_if_stale(client, STEVENBLACK_URL, CACHE_DIR / "stevenblack.txt"),
                    self._download_if_stale(client, URLHAUS_MIRROR_URL, CACHE_DIR / "urlhaus.txt"),
                    self._download_if_stale(client, PHISHING_FILTER_URL, CACHE_DIR / "phishing_filter.txt"),
                    self._download_if_stale(client, PHISHING_ARMY_URL, CACHE_DIR / "phishing_army.txt"),
                    self._download_if_stale(client, BLACKBOOK_URL, CACHE_DIR / "blackbook.txt"),
                    self._download_if_stale(
                        client, IANA_RDAP_BOOTSTRAP, CACHE_DIR / "iana_rdap.json", ttl=IANA_TTL_SECONDS
                    ),
                )

            op_urls: set[str] = set()
            op_hosts: set[str] = set()
            for line in openphish_txt.splitlines():
                u = line.strip().lower()
                if not u or u.startswith("#"):
                    continue
                op_urls.add(u.rstrip("/"))
                h = urlparse(u).hostname
                if h:
                    op_hosts.add(h)

            self.openphish_urls = op_urls
            self.openphish_hosts = op_hosts
            self.phishing_db_hosts = _parse_domain_lines(phishdb_txt)
            self.stevenblack_hosts = _parse_domain_lines(steven_txt)
            self.urlhaus_hosts = _parse_domain_lines(urlhaus_txt)
            self.phishing_filter_hosts = _parse_domain_lines(pfilter_txt)
            self.phishing_army_hosts = _parse_domain_lines(parmy_txt)
            self.blackbook_hosts = _parse_domain_lines(blackbook_txt)

            tld_map: dict[str, str] = dict(EXTRA_RDAP_SERVERS)
            if iana_txt:
                try:
                    iana_data = json.loads(iana_txt)
                    for tlds, urls in iana_data.get("services", []):
                        if urls:
                            base = urls[0].rstrip("/")
                            for tld in tlds:
                                tld_map[tld.lower()] = base
                except Exception:
                    pass
            self.rdap_tld_map = tld_map
            self._loaded = True

    def get_sources_metadata(self) -> dict[str, Any]:
        sources = [
            {
                "name": "OpenPhish Community",
                "url": "https://openphish.com/",
                "count": len(self.openphish_urls),
                "unit": "URLs",
                "updated_at": self._file_updated_iso(CACHE_DIR / "openphish.txt"),
                "notes": "Active phishing URLs",
            },
            {
                "name": "Phishing.Database",
                "url": "https://github.com/Phishing-Database/Phishing.Database",
                "count": len(self.phishing_db_hosts),
                "unit": "domains",
                "updated_at": self._file_updated_iso(CACHE_DIR / "phishing_db.txt"),
                "notes": "Active phishing domains",
            },
            {
                "name": "URLhaus Domains (Curben mirror)",
                "url": "https://gitlab.com/malware-filter/urlhaus-filter",
                "count": len(self.urlhaus_hosts),
                "unit": "domains",
                "updated_at": self._file_updated_iso(CACHE_DIR / "urlhaus.txt"),
                "notes": "Malware distribution domains (abuse.ch URLhaus mirror)",
            },
            {
                "name": "Phishing Filter (PhishTank + OpenPhish)",
                "url": "https://gitlab.com/malware-filter/phishing-filter",
                "count": len(self.phishing_filter_hosts),
                "unit": "domains",
                "updated_at": self._file_updated_iso(CACHE_DIR / "phishing_filter.txt"),
                "notes": "Mirrors PhishTank and OpenPhish (overlaps with OpenPhish Community)",
            },
            {
                "name": "Phishing Army Extended",
                "url": "https://phishing.army/",
                "count": len(self.phishing_army_hosts),
                "unit": "domains",
                "updated_at": self._file_updated_iso(CACHE_DIR / "phishing_army.txt"),
                "notes": "Aggregated phishing domain blocklist",
            },
            {
                "name": "Stamparm Blackbook",
                "url": "https://github.com/stamparm/blackbook",
                "count": len(self.blackbook_hosts),
                "unit": "domains",
                "updated_at": self._file_updated_iso(CACHE_DIR / "blackbook.txt"),
                "notes": "Malware C2 domain list",
            },
            {
                "name": "StevenBlack Hosts",
                "url": "https://github.com/StevenBlack/hosts",
                "count": len(self.stevenblack_hosts),
                "unit": "domains",
                "updated_at": self._file_updated_iso(CACHE_DIR / "stevenblack.txt"),
                "notes": "Primarily ads and trackers (weak risk penalty, not a malicious verdict)",
            },
            {
                "name": "Cloudflare Security DNS (1.1.1.2)",
                "url": "https://developers.cloudflare.com/1.1.1.1/setup/",
                "count": None,
                "unit": "live DoH",
                "updated_at": "Real-time",
                "notes": "Live malware and phishing DNS-over-HTTPS check",
            },
            {
                "name": "IANA RDAP Bootstrap",
                "url": "https://data.iana.org/rdap/dns.json",
                "count": len(self.rdap_tld_map),
                "unit": "TLDs",
                "updated_at": self._file_updated_iso(CACHE_DIR / "iana_rdap.json"),
                "notes": "Authoritative RDAP server map (lookup metadata, not a threat list)",
            },
        ]
        return {
            "list_count": 8,
            "sources": sources,
        }

    def check_feeds(self, url: str, host: str) -> dict[str, Any]:
        norm_url = url.strip().lower().rstrip("/")
        norm_host = host.strip().lower()
        base_domain = extract_registrable_domain(norm_host)

        op_match = (
            norm_url in self.openphish_urls
            or norm_host in self.openphish_hosts
            or base_domain in self.openphish_hosts
        )
        pdb_match = norm_host in self.phishing_db_hosts or base_domain in self.phishing_db_hosts
        sb_match = norm_host in self.stevenblack_hosts or base_domain in self.stevenblack_hosts
        uh_match = norm_host in self.urlhaus_hosts or base_domain in self.urlhaus_hosts
        pf_match = norm_host in self.phishing_filter_hosts or base_domain in self.phishing_filter_hosts
        pa_match = norm_host in self.phishing_army_hosts or base_domain in self.phishing_army_hosts
        bb_match = norm_host in self.blackbook_hosts or base_domain in self.blackbook_hosts

        return {
            "openphish": {
                "flagged": op_match,
                "feed_size": len(self.openphish_urls),
                "detail": "Matched OpenPhish active phishing feed" if op_match else f"Clean ({len(self.openphish_urls):,} URLs)",
            },
            "phishing_database": {
                "flagged": pdb_match,
                "feed_size": len(self.phishing_db_hosts),
                "detail": "Matched Phishing.Database active list" if pdb_match else f"Clean ({len(self.phishing_db_hosts):,} domains)",
            },
            "urlhaus": {
                "flagged": uh_match,
                "feed_size": len(self.urlhaus_hosts),
                "detail": "Matched URLhaus malware domain feed" if uh_match else f"Clean ({len(self.urlhaus_hosts):,} domains)",
            },
            "phishing_filter": {
                "flagged": pf_match,
                "feed_size": len(self.phishing_filter_hosts),
                "detail": "Matched PhishTank/OpenPhish mirror" if pf_match else f"Clean ({len(self.phishing_filter_hosts):,} domains)",
            },
            "phishing_army": {
                "flagged": pa_match,
                "feed_size": len(self.phishing_army_hosts),
                "detail": "Matched Phishing Army blocklist" if pa_match else f"Clean ({len(self.phishing_army_hosts):,} domains)",
            },
            "blackbook": {
                "flagged": bb_match,
                "feed_size": len(self.blackbook_hosts),
                "detail": "Matched Blackbook malware C2 list" if bb_match else f"Clean ({len(self.blackbook_hosts):,} domains)",
            },
            "stevenblack": {
                "flagged": sb_match,
                "feed_size": len(self.stevenblack_hosts),
                "detail": "Matched StevenBlack malware/adware hosts" if sb_match else f"Clean ({len(self.stevenblack_hosts):,} domains)",
            },
        }


feed_store = ThreatFeedStore()


async def check_ollama_health(model_name: str = "llama3.2:latest") -> dict[str, Any]:
    """Ping local or configured Ollama daemon to report real live availability."""
    if IS_VERCEL and ("localhost" in OLLAMA_BASE_URL or "127.0.0.1" in OLLAMA_BASE_URL):
        return {"online": False, "model_ready": False, "error": "Cloud host without OLLAMA_URL"}
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            resp = await client.get(f"{OLLAMA_BASE_URL}/api/tags")
            resp.raise_for_status()
            models = [m.get("name", "") for m in resp.json().get("models", [])]
            has_model = any(m == model_name or m.startswith(model_name.split(":")[0]) for m in models)
            return {"online": True, "model_ready": has_model, "models": models}
    except Exception as exc:
        return {"online": False, "model_ready": False, "error": str(exc)}


async def check_cloudflare_security_dns(host: str) -> dict[str, Any]:
    """Query Cloudflare 1.1.1.2 (malware/phishing-blocking DoH) for the host."""
    if not host:
        return {"flagged": False, "detail": "No host"}
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(
                CLOUDFLARE_SEC_DNS,
                params={"name": host, "type": "A"},
                headers={"Accept": "application/dns-json"},
            )
            resp.raise_for_status()
            data = resp.json()
            answers = data.get("Answer") or []
            ips = [a.get("data", "") for a in answers if a.get("type") == 1]
            blocked = any(ip in {"0.0.0.0", "::"} for ip in ips)
            return {
                "flagged": blocked,
                "detail": (
                    "Blocked by Cloudflare Security DNS (malware/phishing)"
                    if blocked
                    else "Allowed by Cloudflare 1.1.1.2"
                ),
            }
    except Exception as exc:
        return {"flagged": False, "error": str(exc), "detail": "Lookup unavailable"}


async def check_rdap_domain(host: str) -> dict[str, Any]:
    """Fetch registration date, domain age, and registrar via authoritative RDAP."""
    clean_host = (host or "").strip().lower().rstrip(".")
    ext = _TLD_EXTRACTOR(clean_host)
    domain = ext.top_domain_under_public_suffix

    if clean_host and _is_shared_hosting_host(clean_host, ext):
        return {
            "available": False,
            "domain": domain or clean_host,
            "age_meaningful": False,
            "detail": "Shared hosting suffix (domain age not meaningful)",
        }

    if not domain or "." not in domain:
        return {
            "available": False,
            "domain": clean_host,
            "age_meaningful": False,
            "detail": "Not a public domain",
        }

    tld = domain.rsplit(".", 1)[-1].lower()
    candidates = []
    if tld in feed_store.rdap_tld_map:
        candidates.append(f"{feed_store.rdap_tld_map[tld]}/domain/{domain}")
    candidates.append(f"{RDAP_BASE_URL}/{domain}")

    try:
        data = None
        last_status = None
        async with httpx.AsyncClient(follow_redirects=True, timeout=7.0) as client:
            for endpoint in candidates:
                resp = await client.get(
                    endpoint,
                    headers={"Accept": "application/rdap+json, application/json"},
                )
                last_status = resp.status_code
                if resp.status_code == 200:
                    data = resp.json()
                    break

        if not data:
            return {
                "available": False,
                "domain": domain,
                "age_meaningful": True,
                "detail": f"RDAP HTTP {last_status}",
            }

        created_str = None
        for ev in data.get("events", []):
            if ev.get("eventAction") == "registration":
                created_str = ev.get("eventDate")
                break

        age_days = None
        created_date = None
        if created_str:
            dt = datetime.fromisoformat(created_str.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            age_days = max(0, (datetime.now(timezone.utc) - dt).days)
            created_date = dt.strftime("%Y-%m-%d")

        registrar = "Unknown"
        for ent in data.get("entities", []):
            if "registrar" in (ent.get("roles") or []):
                vcard = ent.get("vcardArray") or []
                if len(vcard) == 2:
                    for item in vcard[1]:
                        if len(item) >= 4 and item[0] == "fn":
                            registrar = str(item[3])
                            break
                if registrar != "Unknown":
                    break

        return {
            "available": True,
            "domain": domain,
            "age_meaningful": True,
            "created_date": created_date,
            "age_days": age_days,
            "registrar": registrar,
        }
    except Exception as exc:
        return {
            "available": False,
            "domain": domain,
            "age_meaningful": True,
            "detail": str(exc),
        }
