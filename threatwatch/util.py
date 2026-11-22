"""HTTP, logging and text-sanitising helpers.

All feed content is untrusted. It is only ever stored and printed as plain
text: HTML is stripped, control characters removed and length capped. Nothing
here follows links found in feed content.
"""
from __future__ import annotations

import html
import logging
import re
import sys
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

USER_AGENT = "threatwatch/0.1 (+threat-intel collector)"
MAX_BYTES = 80 * 1024 * 1024  # ATT&CK bundle is ~50MB; everything else is far smaller
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

log = logging.getLogger("threatwatch")

# Secret values that must never reach a log line (see register_secret / redact).
_SECRETS: set[str] = set()


def register_secret(value: str | None) -> None:
    """Mark a value (e.g. an API key embedded in a URL) for redaction in all
    threatwatch log output. Its URL-quoted form is redacted as well."""
    from urllib.parse import quote
    if value and len(value) >= 4:
        _SECRETS.add(value)
        _SECRETS.add(quote(value, safe=""))


def redact(text, extra: tuple[str, ...] = ()) -> str:
    text = str(text)
    for s in sorted({*_SECRETS, *(e for e in extra if e)}, key=len, reverse=True):
        text = text.replace(s, "***")
    return text


class RedactFilter(logging.Filter):
    """Handler filter: replaces registered secrets in the formatted message and traceback."""

    def filter(self, record: logging.LogRecord) -> bool:
        if _SECRETS:
            record.msg, record.args = redact(record.getMessage()), None
            if record.exc_info:
                record.exc_text = redact(logging.Formatter().formatException(record.exc_info))
                record.exc_info = None
            if record.stack_info:
                record.stack_info = redact(record.stack_info)
        return True


def setup_logging(log_path: Path | None = None, verbose: bool = False) -> None:
    root = logging.getLogger("threatwatch")
    if root.handlers:
        return
    root.setLevel(logging.DEBUG)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    err = logging.StreamHandler(sys.stderr)
    err.setLevel(logging.INFO if verbose else logging.WARNING)
    err.setFormatter(fmt)
    err.addFilter(RedactFilter())
    root.addHandler(err)
    if log_path:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(log_path)
        fh.setLevel(logging.INFO)
        fh.setFormatter(fmt)
        fh.addFilter(RedactFilter())
        root.addHandler(fh)


def session() -> requests.Session:
    s = requests.Session()
    s.headers["User-Agent"] = USER_AGENT
    retry = Retry(total=3, backoff_factor=2, status_forcelist=(429, 500, 502, 503, 504),
                  allowed_methods=("GET", "POST"), respect_retry_after_header=True)
    s.mount("https://", HTTPAdapter(max_retries=retry))
    s.mount("http://", HTTPAdapter(max_retries=retry))
    return s


def fetch(sess: requests.Session, url: str, *, method: str = "GET", timeout: int = 60,
          max_bytes: int = MAX_BYTES, **kw) -> bytes:
    """Fetch a URL with a size cap. Only ever called with URLs from config.yaml."""
    with sess.request(method, url, timeout=timeout, stream=True, **kw) as r:
        r.raise_for_status()
        chunks, total = [], 0
        for chunk in r.iter_content(65536):
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"response from {url} exceeds {max_bytes} bytes")
            chunks.append(chunk)
        return b"".join(chunks)


_TAG_RE = re.compile(r"<[^>]*>")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f​-‏‪-‮⁦-⁩]")
_WS_RE = re.compile(r"\s+")


def clean_text(value, limit: int = 600) -> str:
    """Plain, single-line, length-capped text from untrusted input."""
    if value is None:
        return ""
    text = str(value)
    text = _TAG_RE.sub(" ", text)
    text = html.unescape(text)
    text = _TAG_RE.sub(" ", text)  # tags that were entity-encoded
    text = _CTRL_RE.sub("", text)
    text = _WS_RE.sub(" ", text).strip()
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text


def safe_url(value) -> str:
    url = clean_text(value, 500)
    return url if re.match(r"^https?://[^\s]+$", url) else ""


def find_cves(text: str) -> list[str]:
    return sorted({m.upper() for m in CVE_RE.findall(text or "")})
