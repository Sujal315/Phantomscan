# =============================================================================
#  PhantomScan — Phase 2: Enumeration
# =============================================================================

import socket
import re
import os
import subprocess
import shutil
import json
from urllib.parse import urlparse, urljoin, parse_qs
from concurrent.futures import ThreadPoolExecutor, as_completed
from bs4 import BeautifulSoup

from modules.logger import (
    log_info, log_success, log_warning, log_error, log_dim,
    print_phase_banner, print_section,
)
from modules.utils import (
    normalize_url, extract_domain, get_base_url, build_url,
    safe_get, make_session, is_same_domain, truncate,
)
from config import (
    COMMON_PORTS, BUILTIN_DIRS, DEFAULT_TIMEOUT,
    DEFAULT_THREADS, MAX_CRAWL_PAGES,
)


# =============================================================================
# Main Runner
# =============================================================================
def run_enum(target_url: str, timeout: int = DEFAULT_TIMEOUT) -> dict:
    print_phase_banner(2, "ENUMERATION")

    domain = extract_domain(target_url)
    base_url = get_base_url(target_url)
    session = make_session(timeout)

    results = {
        "open_ports": [],
        "found_dirs": [],
        "parameters": [],
        "crawled_pages": [],
        "login_forms": [],
    }

    results["open_ports"] = _port_scan(domain)
    results["found_dirs"] = _dir_brute(base_url, session, timeout)

    # Internal crawler
    crawled = _crawl(target_url, domain, base_url, session, timeout)
    results["crawled_pages"] = crawled

    results["parameters"] = _param_discovery(crawled, target_url)
    results["login_forms"] = _detect_login_forms(crawled, session, timeout)

    return results

# =============================================================================
# Port Scanning (Using python-nmap)
# =============================================================================
def _port_scan(host: str) -> list:
    print_section("Port Scanning (Nmap Engine)")
    log_info(f"Running full port scan on {host} ...")

    import nmap

    open_ports = []

    try:
        nm = nmap.PortScanner()

        # -p-  → all ports
        # -sV  → service version detection
        # -T4  → faster timing
        nm.scan(hosts=host, arguments='-sV -T4')

    except Exception as e:
        log_error(f"Nmap scan failed: {e}")
        return []

    for scanned_host in nm.all_hosts():

        log_info(f"Host: {scanned_host}")
        log_info(f"State: {nm[scanned_host].state()}")

        for proto in nm[scanned_host].all_protocols():
            ports = sorted(nm[scanned_host][proto].keys())

            for port in ports:
                port_data = nm[scanned_host][proto][port]

                if port_data.get("state") == "open":

                    service = port_data.get("name", "unknown")
                    product = port_data.get("product", "")
                    version = port_data.get("version", "")
                    extra = port_data.get("extrainfo", "")

                    full_version = f"{product} {version} {extra}".strip()

                    result = {
                        "port": port,
                        "service": service,
                        "state": "open",
                        "version": full_version
                    }

                    open_ports.append(result)

                    log_success(
                        f"Port {port:5d}/tcp  OPEN  "
                        f"[{service}]  {full_version}"
                    )

    open_ports.sort(key=lambda x: x["port"])

    if not open_ports:
        log_dim("No open ports found")

    return open_ports
# =============================================================================
# Directory Brute Forcing
# =============================================================================
def _dir_brute(base_url: str, session, timeout: int) -> list:
    print_section("Directory & File Brute-forcing")

    wl_path = os.path.join(os.path.dirname(__file__), "..", "wordlists", "dirs.txt")
    wordlist = BUILTIN_DIRS

    if os.path.isfile(wl_path):
        try:
            with open(wl_path) as f:
                wordlist = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        except Exception:
            pass

    found = []

    def check_path(path: str):
        url = build_url(base_url, path)
        resp = safe_get(url, session=session, timeout=timeout, allow_redirects=False)

        if resp and resp.status_code in (200, 301, 302, 403):
            return {
                "url": url,
                "status": resp.status_code,
                "size": len(resp.content),
            }
        return None

    with ThreadPoolExecutor(max_workers=DEFAULT_THREADS) as executor:
        futures = [executor.submit(check_path, p) for p in wordlist]
        for future in as_completed(futures):
            res = future.result()
            if res:
                found.append(res)
                log_success(f"[{res['status']}] {res['url']}")

    found.sort(key=lambda x: x["url"])
    return found


# =============================================================================
# Internal Web Crawling (same-domain)
# =============================================================================
def _resolve_binary(name: str) -> str:
    # Check common Go paths first to avoid Python package conflicts (like python-httpx)
    go_path = os.path.expanduser(f"~/go/bin/{name}")
    if os.path.isfile(go_path) and os.access(go_path, os.X_OK):
        return go_path
    
    bin_path = shutil.which(name)
    return bin_path if bin_path else ""

def _crawl(target_url: str, domain: str, base_url: str, session, timeout: int) -> list:
    print_section("Web Crawling (Hakrawler + HTTPX)")

    hakrawler_bin = _resolve_binary("hakrawler")
    httpx_bin = _resolve_binary("httpx")

    if not hakrawler_bin or not httpx_bin:
        log_warning("hakrawler or httpx not found. Skipping advanced crawl.")
        return []

    log_info(f"Crawling {target_url} using hakrawler and probing with httpx...")
    crawled = []
    seen_urls = set()
    try:
        # Run hakrawler to discover URLs
        hak_proc = subprocess.run(
            [hakrawler_bin, "-d", "4"],
            input=target_url + "\n",
            capture_output=True,
            text=True,
            timeout=120
        )
        
        urls = [u.strip() for u in hak_proc.stdout.splitlines() if u.strip()]
        if not urls:
            log_dim("No URLs discovered by hakrawler")
            return []

        log_success(f"Hakrawler found {len(urls)} URLs. Probing with httpx...")

        # Run httpx to get status codes and titles
        httpx_proc = subprocess.run(
            [httpx_bin, "-title", "-status-code", "-json", "-silent"],
            input="\n".join(urls),
            capture_output=True,
            text=True,
            timeout=120
        )
        
        for line in httpx_proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            
            try:
                data = json.loads(line)
                c_url = data.get("url")
                
                # Check if it's same domain
                if not is_same_domain(c_url, domain):
                    continue

                status = data.get("status_code", 0)
                title = data.get("title", "")
                
                parsed = urlparse(c_url)

                # Remove parameter values (keep only param keys)
                query_keys = sorted(parse_qs(parsed.query).keys())
                endpoint_key = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{'&'.join(query_keys)}"

                if endpoint_key in seen_urls:
                    continue

                seen_urls.add(endpoint_key)

                crawled.append({
                    "url": c_url,
                    "status": status,
                    "title": title,
                    "forms": 0
                })
                
                log_dim(f"[{status}] {truncate(c_url, 70)}")
            except json.JSONDecodeError:
                pass
                
    except Exception as e:
        log_error(f"Crawling error: {e}")

    log_success(f"Crawled {len(crawled)} pages")
    return crawled
# =============================================================================
# Parameter Discovery
# =============================================================================
def _param_discovery(crawled_pages: list, target_url: str) -> list:
    print_section("Parameter Discovery")

    params = set()
    all_urls = [p["url"] for p in crawled_pages] + [target_url]

    for url in all_urls:
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        for key in qs:
            params.add(key)

    param_list = sorted(params)

    if param_list:
        for p in param_list:
            log_info(f"Param: {p}")
    else:
        log_dim("No URL parameters discovered")

    return param_list


# =============================================================================
# Login Form Detection
# =============================================================================
def _detect_login_forms(crawled_pages: list, session, timeout: int) -> list:
    print_section("Login Form Detection")

    login_forms = []

    for page in crawled_pages:
        url = page["url"]
        resp = safe_get(url, session=session, timeout=timeout)

        if not resp:
            continue

        soup = BeautifulSoup(resp.text, "html.parser")
        forms = soup.find_all("form")

        for form in forms:
            has_password = bool(form.find("input", {"type": "password"}))
            has_user = bool(
                form.find("input", {"type": ["text", "email"]}) or
                form.find("input", attrs={"name": re.compile(r"user|login|email", re.I)})
            )

            if has_password or has_user:
                action = form.get("action", "")
                method = form.get("method", "GET").upper()
                abs_act = urljoin(url, action) if action else url

                login_forms.append({
                    "page": url,
                    "action": abs_act,
                    "method": method,
                    "has_password_field": has_password,
                })

                log_success(f"Login form @ {truncate(url, 55)} [{method}]")

    if not login_forms:
        log_dim("No login forms detected")

    return login_forms
