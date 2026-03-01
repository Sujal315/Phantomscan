# =============================================================================
#  PhantomScan — Utils: Shared HTTP Helpers & URL Utilities
# =============================================================================

import re
import time
import urllib.parse
from typing import Optional

import requests
from requests.exceptions import RequestException

from config import DEFAULT_TIMEOUT, USER_AGENT


# ── HTTP Session ──────────────────────────────────────────────────────────────
def make_session(timeout: int = DEFAULT_TIMEOUT) -> requests.Session:
    """Create a pre-configured requests session."""
    session = requests.Session()
    session.headers.update({
        "User-Agent":      USER_AGENT,
        "Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Accept-Encoding": "gzip, deflate",
        "Connection":      "close",
    })
    session.verify = False  # Allow self-signed certs
    return session


def safe_get(
    url: str,
    session: requests.Session = None,
    timeout: int = DEFAULT_TIMEOUT,
    allow_redirects: bool = True,
    params: dict = None,
    headers: dict = None,
) -> Optional[requests.Response]:
    """Safe HTTP GET — returns None on any error."""
    try:
        if session is None:
            session = make_session(timeout)
        resp = session.get(
            url,
            timeout=timeout,
            allow_redirects=allow_redirects,
            params=params,
            headers=headers,
        )
        return resp
    except RequestException:
        return None
    except Exception:
        return None


def safe_head(
    url: str,
    session: requests.Session = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> Optional[requests.Response]:
    """Safe HTTP HEAD — returns None on any error."""
    try:
        if session is None:
            session = make_session(timeout)
        return session.head(url, timeout=timeout, allow_redirects=True)
    except Exception:
        return None


# ── URL Utilities ─────────────────────────────────────────────────────────────
def normalize_url(url: str) -> str:
    """Ensure the URL has a scheme and no trailing slash."""
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url.rstrip("/")


def extract_domain(url: str) -> str:
    """Extract bare domain (no scheme, no path) from a URL."""
    parsed = urllib.parse.urlparse(normalize_url(url))
    return parsed.netloc.split(":")[0]  # strip port if present


def get_base_url(url: str) -> str:
    """Return scheme + netloc (e.g. https://example.com)."""
    parsed = urllib.parse.urlparse(normalize_url(url))
    return f"{parsed.scheme}://{parsed.netloc}"


def is_same_domain(url: str, base_domain: str) -> bool:
    """Check if a URL belongs to the same base domain."""
    try:
        parsed = urllib.parse.urlparse(url)
        host   = parsed.netloc.split(":")[0]
        return host == base_domain or host.endswith("." + base_domain)
    except Exception:
        return False


def build_url(base: str, path: str) -> str:
    """Safely join a base URL with a path."""
    return urllib.parse.urljoin(base.rstrip("/") + "/", path.lstrip("/"))


def get_query_params(url: str) -> dict:
    """Extract query string parameters from a URL as a dict."""
    parsed = urllib.parse.urlparse(url)
    return dict(urllib.parse.parse_qsl(parsed.query))


def inject_param(url: str, param: str, value: str) -> str:
    """Replace or add a single query parameter in a URL."""
    parsed = urllib.parse.urlparse(url)
    params = dict(urllib.parse.parse_qsl(parsed.query))
    params[param] = value
    new_query = urllib.parse.urlencode(params)
    return urllib.parse.urlunparse(parsed._replace(query=new_query))


def extract_links(html: str, base_url: str) -> list:
    """Extract all href links from HTML using regex (fast, no lxml dep here)."""
    links = re.findall(r'href=["\']([^"\']+)["\']', html, re.IGNORECASE)
    absolute = []
    for link in links:
        if link.startswith("http"):
            absolute.append(link)
        elif link.startswith("//"):
            scheme = urllib.parse.urlparse(base_url).scheme
            absolute.append(f"{scheme}:{link}")
        elif link.startswith("/"):
            absolute.append(get_base_url(base_url) + link)
        elif not link.startswith(("#", "mailto:", "javascript:", "tel:")):
            absolute.append(build_url(base_url, link))
    return list(set(absolute))


# ── Misc ──────────────────────────────────────────────────────────────────────
def rate_limit(seconds: float = 0.2):
    """Simple rate-limiter sleep."""
    time.sleep(seconds)


def truncate(text: str, length: int = 80) -> str:
    """Truncate a string with ellipsis."""
    return text if len(text) <= length else text[:length - 3] + "..."
