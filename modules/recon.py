# =============================================================================
#  PhantomScan — Phase 1: Reconnaissance
# =============================================================================

import socket
import ssl
import datetime
from typing import Optional
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

from modules.logger import (
    log_info, log_success, log_warning, log_error,
    log_dim, print_phase_banner, print_section,
)
from modules.utils import (
    normalize_url, extract_domain, get_base_url, safe_get, make_session, rate_limit,
)
from config import (
    DNS_RECORD_TYPES, BUILTIN_SUBDOMAINS, DEFAULT_TIMEOUT, DEFAULT_THREADS,
)

# Optional whois / dns imports (graceful degradation)
try:
    import whois as python_whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

try:
    import dns.resolver
    import dns.exception
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False


# ── Technology Fingerprint Signatures ─────────────────────────────────────────
TECH_SIGNATURES = {
    "WordPress":      {"headers": [], "body": ["wp-content/", "wp-includes/", "wp-login.php"]},
    "Joomla":         {"headers": [], "body": ["/components/com_", "Joomla!"]},
    "Drupal":         {"headers": ["X-Generator: Drupal"], "body": ["sites/default/files", "Drupal.settings"]},
    "Laravel":        {"headers": ["laravel_session", "XSRF-TOKEN"], "body": ["laravel"]},
    "Django":         {"headers": ["csrfmiddlewaretoken"], "body": ["__django"]},
    "Ruby on Rails":  {"headers": ["X-Runtime"], "body": ["Powered by Ruby on Rails"]},
    "ASP.NET":        {"headers": ["X-AspNet-Version", "X-Powered-By: ASP.NET"], "body": ["__VIEWSTATE", "ASP.NET"]},
    "PHP":            {"headers": ["X-Powered-By: PHP"], "body": ["<?php"]},
    "Node.js/Express":{"headers": ["X-Powered-By: Express"], "body": []},
    "Nginx":          {"headers": ["Server: nginx"], "body": []},
    "Apache":         {"headers": ["Server: Apache"], "body": []},
    "IIS":            {"headers": ["Server: Microsoft-IIS"], "body": []},
    "Cloudflare":     {"headers": ["CF-RAY", "cf-cache-status"], "body": []},
    "jQuery":         {"headers": [], "body": ["jquery.min.js", "jquery-", "/jquery.js"]},
    "Bootstrap":      {"headers": [], "body": ["bootstrap.min.css", "bootstrap.css"]},
    "React":          {"headers": [], "body": ["react.min.js", "react-dom", "__reactFiber"]},
    "Vue.js":         {"headers": [], "body": ["vue.min.js", "Vue.js", "__vue__"]},
    "Angular":        {"headers": [], "body": ["angular.min.js", "ng-app", "ng-version"]},
    "Next.js":        {"headers": ["x-nextjs-cache"], "body": ["__NEXT_DATA__", "_next/static"]},
}


def run_recon(target_url: str, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Execute all Phase 1 reconnaissance tasks and return findings dict."""
    print_phase_banner(1, "RECONNAISSANCE")

    domain  = extract_domain(target_url)
    base    = get_base_url(target_url)
    results = {
        "domain":       domain,
        "base_url":     base,
        "whois":        {},
        "dns":          {},
        "subdomains":   [],
        "http_headers": {},
        "technologies": [],
        "ssl_info":     {},
        "server_info":  {},
    }

    # Run each sub-task
    results["whois"]        = _whois_lookup(domain)
    results["dns"]          = _dns_enum(domain)
    results["subdomains"]   = _subdomain_discovery(domain, timeout)
    resp = _http_header_analysis(base, timeout)
    results["http_headers"] = resp.get("headers", {})
    results["server_info"]  = resp.get("server_info", {})
    results["technologies"] = _tech_detection(base, timeout)
    results["ssl_info"]     = _ssl_info(domain)

    return results


# ── WHOIS ─────────────────────────────────────────────────────────────────────
def _whois_lookup(domain: str) -> dict:
    print_section("WHOIS Lookup")
    if not WHOIS_AVAILABLE:
        log_warning("python-whois not installed — skipping WHOIS")
        return {}
    try:
        w = python_whois.whois(domain)
        data = {
            "registrar":      _safe_str(getattr(w, "registrar",      None)),
            "creation_date":  _safe_date(getattr(w, "creation_date",  None)),
            "expiration_date":_safe_date(getattr(w, "expiration_date",None)),
            "updated_date":   _safe_date(getattr(w, "updated_date",   None)),
            "name_servers":   _safe_list(getattr(w, "name_servers",   None)),
            "registrant":     _safe_str(getattr(w, "registrant_name", None)),
            "emails":         _safe_list(getattr(w, "emails",         None)),
            "country":        _safe_str(getattr(w, "country",         None)),
            "org":            _safe_str(getattr(w, "org",             None)),
        }
        log_success(f"WHOIS: Registrar = {data['registrar'] or 'N/A'}")
        log_info(   f"       Created   = {data['creation_date']   or 'N/A'}")
        log_info(   f"       Expires   = {data['expiration_date'] or 'N/A'}")
        if data["emails"]:
            log_info(f"       Emails    = {', '.join(data['emails'][:3])}")
        return data
    except Exception as e:
        log_error(f"WHOIS failed: {e}")
        return {}


# ── DNS Enumeration ───────────────────────────────────────────────────────────
def _dns_enum(domain: str) -> dict:
    print_section("DNS Enumeration")
    if not DNS_AVAILABLE:
        log_warning("dnspython not installed — skipping DNS enum")
        return {}

    records = {}
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5

    for rtype in DNS_RECORD_TYPES:
        try:
            answers = resolver.resolve(domain, rtype)
            values  = []
            for rdata in answers:
                val = str(rdata).strip('"')
                values.append(val)
            records[rtype] = values
            log_success(f"DNS {rtype:5s}: {', '.join(values[:3])}")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout,
                dns.resolver.NoNameservers):
            records[rtype] = []
        except Exception:
            records[rtype] = []

    return records


# ── Subdomain Discovery ───────────────────────────────────────────────────────
def _subdomain_discovery(domain: str, timeout: int) -> list:
    print_section("Subdomain Discovery (Passive Wordlist)")
    found      = []
    wordlist   = BUILTIN_SUBDOMAINS
    session    = make_session(timeout)

    def check_subdomain(sub: str):
        sub_domain = f"{sub}.{domain}"
        try:
            socket.setdefaulttimeout(3)
            socket.gethostbyname(sub_domain)
            # Also try HTTP to get more info
            resp = safe_get(f"https://{sub_domain}", session=session, timeout=timeout)
            if resp is None:
                resp = safe_get(f"http://{sub_domain}", session=session, timeout=timeout)
            status = resp.status_code if resp else "DNS only"
            return {"subdomain": sub_domain, "status": str(status)}
        except (socket.gaierror, socket.herror):
            return None
        except Exception:
            return None

    log_info(f"Checking {len(wordlist)} subdomains for {domain}...")
    with ThreadPoolExecutor(max_workers=DEFAULT_THREADS) as executor:
        futures = {executor.submit(check_subdomain, s): s for s in wordlist}
        for future in as_completed(futures):
            result = future.result()
            if result:
                found.append(result)
                log_success(f"Found: {result['subdomain']}  [{result['status']}]")

    if not found:
        log_dim("No subdomains discovered")
    return found


# ── HTTP Header Analysis ──────────────────────────────────────────────────────
def _http_header_analysis(base_url: str, timeout: int) -> dict:
    print_section("HTTP Header Analysis")
    resp = safe_get(base_url, timeout=timeout, allow_redirects=True)
    if not resp:
        log_error("Could not fetch target — check URL and connectivity")
        return {"headers": {}, "server_info": {}}

    headers = dict(resp.headers)
    log_success(f"HTTP {resp.status_code}  |  Final URL: {resp.url}")

    server_info = {
        "status_code":    resp.status_code,
        "final_url":      resp.url,
        "content_type":   headers.get("Content-Type", ""),
        "content_length": headers.get("Content-Length", ""),
        "server":         headers.get("Server", ""),
        "x_powered_by":   headers.get("X-Powered-By", ""),
        "cookies":        _parse_cookies(resp),
    }

    interesting = {
        "Server":         headers.get("Server", ""),
        "X-Powered-By":   headers.get("X-Powered-By", ""),
        "X-Generator":    headers.get("X-Generator", ""),
        "X-Frame-Options":headers.get("X-Frame-Options", ""),
        "Content-Security-Policy": headers.get("Content-Security-Policy", ""),
        "Strict-Transport-Security": headers.get("Strict-Transport-Security", ""),
    }
    for k, v in interesting.items():
        if v:
            log_info(f"  {k}: {v[:80]}")

    return {"headers": headers, "server_info": server_info}


def _parse_cookies(resp: requests.Response) -> list:
    cookies = []
    for c in resp.cookies:
        flags = []
        if not c.has_nonstandard_attr("HttpOnly") and "httponly" not in str(c._rest).lower():
            flags.append("Missing HttpOnly")
        if not c.secure:
            flags.append("Missing Secure flag")
        cookies.append({
            "name":  c.name,
            "flags": flags,
        })
    return cookies


# ── Technology Detection ──────────────────────────────────────────────────────
def _tech_detection(base_url: str, timeout: int) -> list:
    print_section("Technology Detection")
    resp = safe_get(base_url, timeout=timeout)
    if not resp:
        log_error("Could not fetch page for tech detection")
        return []

    headers_str = " ".join(f"{k}: {v}" for k, v in resp.headers.items())
    body        = resp.text[:50000]  # limit body scan
    detected    = []

    for tech, sigs in TECH_SIGNATURES.items():
        matched = False
        for h_sig in sigs["headers"]:
            if h_sig.lower() in headers_str.lower():
                matched = True
                break
        if not matched:
            for b_sig in sigs["body"]:
                if b_sig.lower() in body.lower():
                    matched = True
                    break
        if matched:
            detected.append(tech)
            log_success(f"Detected: {tech}")

    if not detected:
        log_dim("No known technologies fingerprinted")
    return detected


# ── SSL/TLS Certificate Info ──────────────────────────────────────────────────
def _ssl_info(domain: str) -> dict:
    print_section("SSL/TLS Certificate")
    try:
        ctx  = ssl.create_default_context()
        conn = ctx.wrap_socket(socket.socket(socket.AF_INET), server_hostname=domain)
        conn.settimeout(5)
        conn.connect((domain, 443))
        cert = conn.getpeercert()
        conn.close()

        not_after  = cert.get("notAfter", "")
        not_before = cert.get("notBefore", "")
        subject    = dict(x[0] for x in cert.get("subject", []))
        issuer     = dict(x[0] for x in cert.get("issuer",  []))

        # Check expiry
        try:
            exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days_left = (exp - datetime.datetime.utcnow()).days
            expiry_status = "OK" if days_left > 30 else (
                "EXPIRING SOON" if days_left > 0 else "EXPIRED"
            )
        except Exception:
            days_left = -1
            expiry_status = "Unknown"

        data = {
            "subject":       subject,
            "issuer":        issuer,
            "not_before":    not_before,
            "not_after":     not_after,
            "days_left":     days_left,
            "expiry_status": expiry_status,
            "san":           [v for t, v in cert.get("subjectAltName", []) if t == "DNS"],
        }

        log_success(f"Issuer  : {issuer.get('organizationName', 'N/A')}")
        log_info(   f"Expires : {not_after}  ({days_left} days left — {expiry_status})")
        return data
    except ssl.SSLError as e:
        log_warning(f"SSL error: {e}")
        return {"error": str(e)}
    except Exception as e:
        log_dim(f"SSL/TLS: {e}")
        return {}


# ── Helpers ───────────────────────────────────────────────────────────────────
def _safe_str(val) -> str:
    if val is None:
        return ""
    if isinstance(val, list):
        val = val[0] if val else ""
    return str(val).strip()

def _safe_list(val) -> list:
    if val is None:
        return []
    if isinstance(val, list):
        return [str(v).strip().lower() for v in val if v]
    return [str(val).strip().lower()]

def _safe_date(val) -> str:
    if val is None:
        return ""
    if isinstance(val, list):
        val = val[0]
    if isinstance(val, datetime.datetime):
        return val.strftime("%Y-%m-%d")
    return str(val)[:10]
