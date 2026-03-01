# =============================================================================
#  PhantomScan — Phase 3: Vulnerability Checks
# =============================================================================

import re
from urllib.parse import urlparse, urlencode, parse_qsl, urlunparse
from concurrent.futures import ThreadPoolExecutor, as_completed

from modules.logger import (
    log_info, log_success, log_warning, log_error, log_dim,
    log_vuln, print_phase_banner, print_section,
)
from modules.utils import (
    normalize_url, safe_get, make_session, build_url, get_base_url,
    get_query_params, inject_param, rate_limit, truncate,
)
from config import (
    SQLI_PAYLOADS, SQLI_ERRORS,
    XSS_PAYLOADS, XSS_MARKER,
    REDIRECT_PARAMS, REDIRECT_PAYLOADS,
    SECURITY_HEADERS,
    SSRF_PAYLOADS, SSRF_PARAMS,
    LFI_PAYLOADS, LFI_PARAMS,
    SENSITIVE_FILES,
    DEFAULT_TIMEOUT, DEFAULT_THREADS,
    RISK_WEIGHTS, RISK_THRESHOLDS,
)


def run_vulns(
    target_url: str,
    recon_data:  dict,
    enum_data:   dict,
    timeout:     int = DEFAULT_TIMEOUT,
) -> list:
    """Execute all Phase 3 vulnerability checks. Returns list of finding dicts."""
    print_phase_banner(3, "VULNERABILITY ASSESSMENT")

    session  = make_session(timeout)
    base_url = get_base_url(target_url)
    findings = []

    # Collect all URLs that have parameters (for injection testing)
    param_urls = _collect_param_urls(target_url, enum_data)

    # ── 1. Security Header Misconfiguration ───────────────────────────────────
    findings += _check_security_headers(
        recon_data.get("http_headers", {}), target_url
    )

    # ── 2. Cookie Security ────────────────────────────────────────────────────
    findings += _check_cookie_security(
        recon_data.get("server_info", {}).get("cookies", []), target_url
    )

    # ── 3. Exposed Sensitive Files ────────────────────────────────────────────
    findings += _check_exposed_files(base_url, session, timeout)

    # ── 4. SQL Injection ──────────────────────────────────────────────────────
    findings += _check_sqli(param_urls, session, timeout)

    # ── 5. Reflected XSS ─────────────────────────────────────────────────────
    findings += _check_xss(param_urls, session, timeout)

    # ── 6. Open Redirect ─────────────────────────────────────────────────────
    findings += _check_open_redirect(param_urls, session, timeout)

    # ── 7. SSRF Patterns ─────────────────────────────────────────────────────
    findings += _check_ssrf(param_urls, session, timeout)
 
    # ── 8. Command Injection ─────────────────────────────────────────────────────
    findings += _check_command_injection(param_urls, session, timeout)

    # ── 9. Local File Inclusion (LFI) ─────────────────────────────────────────
    findings += _check_lfi(param_urls, session, timeout)

    # ── 10. Info from Recon ───────────────────────────────────────────────────
    findings += _check_exposed_tech(recon_data)

    # ── Deduplicate ───────────────────────────────────────────────────────────
    seen     = set()
    deduped  = []
    for f in findings:
        key = (f.get("category"), f.get("title"), f.get("url", ""))
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    return deduped


# ── Helper: Collect URLs with query params ────────────────────────────────────
def _collect_param_urls(target_url: str, enum_data: dict) -> list:
    """Return unique URLs that carry at least one query parameter."""
    urls = []

    # From crawled pages
    for page in enum_data.get("crawled_pages", []):
        url = page.get("url", "")
        if "?" in url:
            urls.append(url)

    # Always include direct target
    if "?" not in target_url:
        urls.append(f"{target_url}?id=1")
    else:
        urls.append(target_url)

    return list(set(urls))

# ── Finding Builder ───────────────────────────────────────────────────────────
def _finding(
    category:    str,
    title:       str,
    severity:    str,
    url:         str,
    evidence:    str,
    remediation: str,
    parameter:   str = "",
    payload:     str = "",
) -> dict:
    log_vuln(severity, title, truncate(evidence, 70))
    return {
        "category":    category,
        "title":       title,
        "severity":    severity,
        "url":         url,
        "evidence":    evidence,
        "remediation": remediation,
        "parameter":   parameter,
        "payload":     payload,
    }


# ── 1. Security Header Misconfigurations ──────────────────────────────────────
def _check_security_headers(headers: dict, url: str) -> list:
    print_section("Security Header Analysis")
    findings = []
    headers_lower = {k.lower(): v for k, v in headers.items()}

    for header, meta in SECURITY_HEADERS.items():
        if header.lower() not in headers_lower:
            findings.append(_finding(
                category    = "Security Headers",
                title       = f"Missing {header}",
                severity    = meta["severity"],
                url         = url,
                evidence    = f"Header '{header}' not present in HTTP response",
                remediation = meta["remediation"],
            ))
        else:
            log_dim(f"  {header}: ✔  present")

    # Check for information-leaking headers
    for leak_header in ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"]:
        val = headers_lower.get(leak_header.lower(), "")
        if val:
            findings.append(_finding(
                category    = "Information Disclosure",
                title       = f"Information-Leaking Header: {leak_header}",
                severity    = "Low",
                url         = url,
                evidence    = f"{leak_header}: {val}",
                remediation = f"Remove or obfuscate the '{leak_header}' response header to prevent server technology disclosure.",
            ))

    return findings

# ── 1.5 Clickjacking Detection ───────────────────────────────────────────────
def _check_clickjacking(headers: dict, url: str) -> list:
    print_section("Clickjacking Protection")
    findings = []

    # Safety: handle None or invalid headers
    if not isinstance(headers, dict):
        headers = {}

    # Normalize header keys + ensure string values
    headers_lower = {
        str(k).lower(): str(v)
        for k, v in headers.items()
    }

    x_frame = headers_lower.get("x-frame-options", "").lower()
    csp     = headers_lower.get("content-security-policy", "").lower()

    protected = False
    weak_protection = False

    # ── Check X-Frame-Options ─────────────────────────────
    if x_frame:
        if any(opt in x_frame for opt in ["deny", "sameorigin"]):
            protected = True
        else:
            weak_protection = True

    # ── Check CSP frame-ancestors ─────────────────────────
    if csp:
        if "frame-ancestors" in csp:
            if "*" in csp:
                weak_protection = True
            else:
                protected = True

    # ── Decision Logic ────────────────────────────────────
    if not protected:
        findings.append(_finding(
            category    = "Clickjacking",
            title       = "Missing Clickjacking Protection",
            severity    = "Medium",
            url         = url,
            evidence    = "No effective X-Frame-Options or CSP frame-ancestors directive found",
            remediation = (
                "Implement 'X-Frame-Options: DENY' or "
                "'X-Frame-Options: SAMEORIGIN'. "
                "Alternatively use Content-Security-Policy with "
                "'frame-ancestors none;' or a strict trusted domain list."
            ),
        ))

    elif weak_protection:
        findings.append(_finding(
            category    = "Clickjacking",
            title       = "Weak Clickjacking Protection",
            severity    = "Low",
            url         = url,
            evidence    = "Clickjacking header present but appears weak or misconfigured",
            remediation = (
                "Ensure X-Frame-Options is set to DENY or SAMEORIGIN. "
                "Avoid wildcard (*) in CSP frame-ancestors directive."
            ),
        ))
    else:
        log_dim("Clickjacking protection properly configured")

    return findings
    
# ── 2. Cookie Security ────────────────────────────────────────────────────────
def _check_cookie_security(cookies: list, url: str) -> list:
    print_section("Cookie Security")
    findings = []
    if not cookies:
        log_dim("No cookies to inspect")
        return findings

    for cookie in cookies:
        name  = cookie.get("name", "?")
        flags = cookie.get("flags", [])
        for flag in flags:
            findings.append(_finding(
                category    = "Cookie Security",
                title       = f"Cookie '{name}': {flag}",
                severity    = "Medium",
                url         = url,
                evidence    = f"Set-Cookie: {name}  —  {flag}",
                remediation = "Set HttpOnly and Secure flags on all session cookies. "
                              "Also consider SameSite=Strict or Lax attribute.",
            ))
        if not flags:
            log_dim(f"Cookie '{name}': flags OK")

    return findings


# ── 3. Exposed Sensitive Files ────────────────────────────────────────────────
def _check_exposed_files(base_url: str, session, timeout: int) -> list:
    print_section("Exposed Sensitive Files / Directories")
    findings = []

    def check_file(path: str):
        url  = build_url(base_url, path)
        resp = safe_get(url, session=session, timeout=timeout, allow_redirects=False)
        if resp is None:
            return None
        sc   = resp.status_code
        if sc in (200, 206):
            # Confirm it's actually readable content
            ctype = resp.headers.get("Content-Type", "")
            if "text/html" in ctype and len(resp.content) < 200:
                return None  # Likely a redirect/error page
            return (path, url, sc, len(resp.content))
        return None

    with ThreadPoolExecutor(max_workers=DEFAULT_THREADS) as executor:
        futures = {executor.submit(check_file, p): p for p in SENSITIVE_FILES}
        for future in as_completed(futures):
            res = future.result()
            if res:
                path, url, sc, size = res
                sev = (
                    "Critical" if any(k in path for k in [".env", "id_rsa", ".git/config", "wp-config", "passwd", "private.key", "certificate"])
                    else "High" if any(k in path for k in ["sql", "backup", "dump", "shell", "config.php", "database"])
                    else "Medium"
                )
                findings.append(_finding(
                    category    = "Exposed Sensitive Files",
                    title       = f"Exposed File: {path}",
                    severity    = sev,
                    url         = url,
                    evidence    = f"HTTP {sc} — {size} bytes",
                    remediation = f"Restrict access to '{path}'. Add deny rules in .htaccess or server config. "
                                  "Remove sensitive files from publicly accessible directories.",
                ))

    if not findings:
        log_dim("No exposed sensitive files detected")
    return findings


# ── 4. SQL Injection ──────────────────────────────────────────────────────────
def _check_sqli(param_urls: list, session, timeout: int) -> list:
    print_section("SQL Injection Detection")
    findings = []

    for base_url in param_urls:

        params = get_query_params(base_url)
        if not params:
            continue

        # Baseline request
        baseline_resp = safe_get(base_url, session=session, timeout=timeout)
        if baseline_resp is None:
            continue

        baseline_body = baseline_resp.text or ""
        baseline_len  = len(baseline_body)
        baseline_time = baseline_resp.elapsed.total_seconds()
        baseline_code = baseline_resp.status_code

        for param in params:

            # Boolean baseline false test
            false_payload = "1 AND 1=2"
            false_url = inject_param(base_url, param, false_payload)
            false_resp = safe_get(false_url, session=session, timeout=timeout)

            false_len = len(false_resp.text) if false_resp else 0

            for payload in SQLI_PAYLOADS:

                test_url = inject_param(base_url, param, payload)
                resp = safe_get(test_url, session=session, timeout=timeout)

                if resp is None:
                    continue

                body   = resp.text or ""
                body_l = body.lower()
                rlen   = len(body)
                rtime  = resp.elapsed.total_seconds()
                status = resp.status_code

                # ─────────────────────────────
                # 1️⃣ Error-Based Detection
                # ─────────────────────────────
                for err in SQLI_ERRORS:
                    if err.lower() in body_l:
                        findings.append(_finding(
                            category="Injection",
                            title=f"SQL Injection (Error-Based) — '{param}'",
                            severity="Critical",
                            url=base_url,
                            evidence=f"Matched DB error pattern: {err}",
                            remediation="Use parameterized queries (prepared statements). Disable verbose DB errors.",
                            parameter=param,
                            payload=payload,
                        ))
                        break

                # HTTP 500 trigger
                if status >= 500 and baseline_code < 500:
                    findings.append(_finding(
                        category="Injection",
                        title=f"SQL Injection (Server Error) — '{param}'",
                        severity="High",
                        url=base_url,
                        evidence=f"HTTP {status} triggered after payload",
                        remediation="Handle exceptions properly and use prepared statements.",
                        parameter=param,
                        payload=payload,
                    ))

                # ─────────────────────────────
                # 2️⃣ Boolean-Based Detection
                # ─────────────────────────────
                if "1=1" in payload:

                    true_len = rlen

                    # Compare baseline vs true vs false
                    if abs(true_len - false_len) > 100 and abs(true_len - baseline_len) > 50:
                        findings.append(_finding(
                            category="Injection",
                            title=f"SQL Injection (Boolean-Based) — '{param}'",
                            severity="High",
                            url=base_url,
                            evidence="Response differs between true/false condition",
                            remediation="Use parameterized queries and strict validation.",
                            parameter=param,
                            payload=payload,
                        ))

                # ─────────────────────────────
                # 3️⃣ Time-Based Detection
                # ─────────────────────────────
                if "sleep" in payload.lower() or "waitfor" in payload.lower():
                    if (rtime - baseline_time) > 2:
                        findings.append(_finding(
                            category="Injection",
                            title=f"SQL Injection (Time-Based) — '{param}'",
                            severity="Critical",
                            url=base_url,
                            evidence=f"Response delayed by {round(rtime - baseline_time,2)}s",
                            remediation="Block time-delay SQL functions and use prepared statements.",
                            parameter=param,
                            payload=payload,
                        ))

    if not findings:
        log_dim("No SQL Injection indicators found")

    return findings

# ── 5. Reflected XSS ─────────────────────────────────────────────────────────
def _check_xss(param_urls: list, session, timeout: int) -> list:
    print_section("Reflected XSS Detection")
    findings = []

    for base_url in param_urls:
        params = get_query_params(base_url)
        if not params:
            continue
        for param in params:
            for payload in XSS_PAYLOADS[:6]:
                test_url = inject_param(base_url, param, payload)
                resp = safe_get(test_url, session=session, timeout=timeout)
                if resp is None:
                    continue
                # Check if payload or marker appears unescaped in response
                if payload.lower() in resp.text.lower() or XSS_MARKER in resp.text:
                    ctype = resp.headers.get("Content-Type", "")
                    if "text/html" in ctype or "application/xhtml" in ctype:
                        findings.append(_finding(
                            category    = "Cross-Site Scripting",
                            title       = f"Reflected XSS — Parameter '{param}'",
                            severity    = "High",
                            url         = base_url,
                            evidence    = f"Payload reflected unescaped: {truncate(payload, 50)}",
                            remediation = "Implement output encoding (HTML entity encoding) for all user-controlled data. "
                                          "Use Content-Security-Policy headers. "
                                          "Validate and sanitize all inputs server-side. "
                                          "Use a modern framework with auto-escaping templates.",
                            parameter   = param,
                            payload     = payload,
                        ))
                        break

    if not findings:
        log_dim("No Reflected XSS indicators found")
    return findings


# ── 6. Open Redirect ─────────────────────────────────────────────────────────
def _check_open_redirect(param_urls: list, session, timeout: int) -> list:
    print_section("Open Redirect Detection")
    findings = []

    for base_url in param_urls:
        params = get_query_params(base_url)
        # Also test redirect-specific param names
        test_params = list(params.keys()) + [
            p for p in REDIRECT_PARAMS if p not in params
        ]
        for param in test_params[:10]:
            for payload in REDIRECT_PAYLOADS[:3]:
                test_url = inject_param(base_url, param, payload)
                resp = safe_get(
                    test_url, session=session, timeout=timeout, allow_redirects=False
                )
                if resp is None:
                    continue
                if resp.status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get("Location", "")
                    if any(ext in location for ext in ["evil.com", "google.com"]):
                        findings.append(_finding(
                            category    = "Open Redirect",
                            title       = f"Open Redirect — Parameter '{param}'",
                            severity    = "Medium",
                            url         = base_url,
                            evidence    = f"Redirected to: {location}  via param '{param}={payload}'",
                            remediation = "Implement a whitelist of allowed redirect destinations. "
                                          "Use relative URLs for internal redirects only. "
                                          "Never trust user-supplied URL parameters for redirects.",
                            parameter   = param,
                            payload     = payload,
                        ))
                        break

    if not findings:
        log_dim("No Open Redirect indicators found")
    return findings


# ── 7. SSRF Patterns ─────────────────────────────────────────────────────────
def _check_ssrf(param_urls: list, session, timeout: int) -> list:
    print_section("SSRF Pattern Detection")
    findings = []
    ssrf_limit = 3  # limit payloads to keep scan fast

    for base_url in param_urls:
        params = get_query_params(base_url)
        # Prefer SSRF-related param names
        test_params = {
            p: v for p, v in params.items()
            if any(sp in p.lower() for sp in SSRF_PARAMS)
        }
        if not test_params:
            test_params = params  # fall back to all params

        for param in list(test_params.keys())[:5]:
            for payload in SSRF_PAYLOADS[:ssrf_limit]:
                test_url = inject_param(base_url, param, payload)
                resp = safe_get(test_url, session=session, timeout=2)
                if resp is None:
                    continue
                body = resp.text.lower()
                # Heuristic: response contains metadata/internal content patterns
                ssrf_indicators = [
                    "ami-id", "instance-id", "local-ipv4",  # AWS metadata
                    "root:", "daemon:", "nobody:",           # /etc/passwd
                    "kernel", "uptime",                      # systemic info
                    "metadata.google.internal",
                ]
                for indicator in ssrf_indicators:
                    if indicator in body:
                        findings.append(_finding(
                            category    = "SSRF",
                            title       = f"Potential SSRF — Parameter '{param}'",
                            severity    = "Critical",
                            url         = base_url,
                            evidence    = f"Payload '{payload}' triggered response containing '{indicator}'",
                            remediation = "Implement server-side URL validation with allowlist. "
                                          "Block requests to private IP ranges (RFC 1918) and metadata endpoints. "
                                          "Use a dedicated egress proxy with strict rules.",
                            parameter   = param,
                            payload     = payload,
                        ))
                        break

    if not findings:
        log_dim("No SSRF indicators found")
    return findings


# =============================================================================
# COMMAND INJECTION
# =============================================================================

def _check_command_injection(param_urls: list, session, timeout: int) -> list:
    print_section("Command Injection Detection")
    findings = []

    payloads = [";id", "&&id", "|id", ";whoami"]
    indicators = ["uid=", "gid=", "root", "linux", "windows"]

    for base_url in param_urls:

        params = get_query_params(base_url) or []
        if not isinstance(params, list):
            continue

        baseline_resp = safe_get(base_url, session=session, timeout=timeout)
        if baseline_resp is None:
            continue

        baseline_text = baseline_resp.text.lower()

        for param in params:
            for payload in payloads:

                test_url = inject_param(base_url, param, payload)
                resp = safe_get(test_url, session=session, timeout=timeout)

                if resp is None:
                    continue

                body = resp.text.lower()

                for indicator in indicators:
                    if indicator in body and indicator not in baseline_text:

                        findings.append(_finding(
                            "Command Injection",
                            f"Possible Command Injection — '{param}'",
                            "Critical",
                            base_url,
                            f"Detected '{indicator}' after payload '{payload}'",
                            "Avoid passing user input into shell commands. "
                            "Use safe APIs and strict validation.",
                            param,
                            payload
                        ))
                        break

    if not findings:
        log_dim("No command injection indicators found")

    return findings

# =============================================================================
# Local File Inclusion (LFI)
# =============================================================================
def _check_lfi(param_urls: list, session, timeout: int) -> list:
    print_section("Local File Inclusion (LFI) Detection")
    findings = []

    # File content signatures
    LINUX_SIGS = [
        "root:x:0:0:",
        "/bin/bash",
        "www-data:x:"
    ]

    WINDOWS_SIGS = [
        "[extensions]",
        "[mci extensions]",
        "fonts.fon",
        "boot.ini"
    ]

    for base_url in param_urls:

        params = get_query_params(base_url)
        if not isinstance(params, dict) or not params:
            continue

        # Prefer typical LFI parameter names
        prioritized_params = [
            p for p in params.keys()
            if any(keyword in p.lower() for keyword in LFI_PARAMS)
        ]

        test_params = prioritized_params if prioritized_params else list(params.keys())

        for param in test_params:

            for payload in LFI_PAYLOADS:

                test_url = inject_param(base_url, param, payload)

                resp = safe_get(
                    test_url,
                    session=session,
                    timeout=timeout,
                    allow_redirects=True
                )

                if not resp or not resp.text:
                    continue

                body = resp.text.lower()

                triggered = False
                evidence_text = ""

                # Detect Linux file disclosure
                for sig in LINUX_SIGS:
                    if sig.lower() in body:
                        triggered = True
                        evidence_text = "Detected Linux system file disclosure (/etc/passwd pattern)"
                        break

                # Detect Windows file disclosure
                if not triggered:
                    for sig in WINDOWS_SIGS:
                        if sig.lower() in body:
                            triggered = True
                            evidence_text = "Detected Windows system file disclosure (win.ini / boot.ini pattern)"
                            break

                if triggered:
                    findings.append(_finding(
                        category="Local File Inclusion",
                        title=f"LFI — Parameter '{param}'",
                        severity="Critical",
                        url=test_url,
                        evidence=f"Payload: {payload} → {evidence_text}",
                        remediation=(
                            "Never pass user input directly to file inclusion functions. "
                            "Use strict allowlists and map user selections to predefined files."
                        ),
                        parameter=param,
                        payload=payload,
                    ))

                    log_success(f"LFI detected on {param} @ {base_url}")

                    break  # stop testing payloads for this param

            if findings:
                break  # stop testing other params on this URL

    if not findings:
        log_dim("No Local File Inclusion indicators found")

    return findings
# ── 10. Technology Exposure ────────────────────────────────────────────────────
def _check_exposed_tech(recon_data: dict) -> list:
    """Flag overly-verbose server/tech banners as Info/Low findings."""
    findings = []
    server = recon_data.get("server_info", {})

    if server.get("server"):
        findings.append(_finding(
            category    = "Information Disclosure",
            title       = f"Server Banner Disclosure: {server['server']}",
            severity    = "Low",
            url         = recon_data.get("base_url", ""),
            evidence    = f"Server: {server['server']}",
            remediation = "Configure your web server to suppress or obscure the Server header.",
        ))

    ssl_info = recon_data.get("ssl_info", {})
    if ssl_info.get("expiry_status") in ("EXPIRING SOON", "EXPIRED"):
        sev = "Critical" if ssl_info["expiry_status"] == "EXPIRED" else "High"
        findings.append(_finding(
            category    = "SSL/TLS",
            title       = f"SSL Certificate {ssl_info['expiry_status']}",
            severity    = sev,
            url         = recon_data.get("base_url", ""),
            evidence    = f"Certificate expires: {ssl_info.get('not_after', '')} ({ssl_info.get('days_left', '?')} days left)",
            remediation = "Renew the SSL/TLS certificate immediately before it expires to avoid service disruption.",
        ))

    return findings

# ── Risk Scoring ─────────────────────────────────────────────────────────────
def calculate_risk_score(findings: list) -> dict:
    """Compute numeric risk score and overall risk level from findings list."""
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    score  = 0

    for f in findings:
        sev = f.get("severity", "Info")
        counts[sev] = counts.get(sev, 0) + 1
        score += RISK_WEIGHTS.get(sev, 0)

    # Cap at 100
    score = min(score, 100)

    level = "Low"
    for lvl in ["Critical", "High", "Medium", "Low"]:
        if score >= RISK_THRESHOLDS[lvl]:
            level = lvl
            break

    return {
        "score":  score,
        "level":  level,
        "counts": counts,
    }
