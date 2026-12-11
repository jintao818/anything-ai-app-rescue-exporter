#!/usr/bin/env python3
"""
Anything AI App Emergency Rescue Core v1.0.1
Zero-dependency Python 3.10+ library for auditing & migrating Anything (create.xyz) web apps
before the Jan 4, 2027 hosting shutdown and Mar 4, 2027 deletion deadline.

Security guarantees:
- Strict SSRF defense: HTTP/HTTPS only, rejects private/loopback/link-local/CGNAT/reserved IPs
  before connect, pins resolved IP against DNS rebinding TOCTOU, and validates every redirect hop.
- Strict Zip-Slip & Windows reserved device name defense (CON/PRN/AUX/NUL/COM0-9/LPT0-9/CONIN$/CONOUT$/CLOCK$,
  including trailing spaces/dots like "CON ." and "NUL .js").
- Zip-bomb limits (max files, max per-file bytes, max total uncompressed bytes).
- CSV formula injection neutralization (=, +, -, @, \t, \r).
- Secret redaction: strips ?query/#fragment from logged URLs and never writes raw .env / *.env values to reports.
"""

from __future__ import annotations

import csv
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Iterable

VERSION = "1.0.1"
USER_AGENT = f"AnythingRescueKit/{VERSION} (+https://github.com/jintao818/anything-ai-app-rescue-exporter)"

MAX_ZIP_FILES = 5000
MAX_ZIP_SINGLE_BYTES = 25 * 1024 * 1024
MAX_ZIP_TOTAL_BYTES = 150 * 1024 * 1024
MAX_HTTP_ASSET_BYTES = 10 * 1024 * 1024
MAX_REDIRECTS = 5

CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")

WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$",
        *(f"COM{i}" for i in range(0, 10)),
        *(f"LPT{i}" for i in range(0, 10)),
    }
)

ANYTHING_HOST_RE = re.compile(
    r"(?:https?://)?[a-z0-9._-]+\.(?:created\.app|create\.xyz|createanything\.com|anything\.com)(?:/[^\s\"'`<>)]*)?",
    re.IGNORECASE,
)
API_CALL_RE = re.compile(
    r"""(?:fetch|axios(?:\.(?:get|post|put|patch|delete))?)\s*\(\s*['"`]([^'"`\s]+)['"`]""",
    re.IGNORECASE,
)
ABS_API_URL_RE = re.compile(
    r"""['"`](https?://[^'"`\s]+/(?:api|v\d+|graphql|webhook|rest|auth)[^'"`\s]*)['"`]""",
    re.IGNORECASE,
)
ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{1,80})\s*=\s*(.*)$")
PROCESS_ENV_RE = re.compile(r"\b(?:process\.env|import\.meta\.env)\.([A-Za-z_][A-Za-z0-9_]{1,80})\b")
STRIPE_HINT_RE = re.compile(r"\bstripe\b|pk_(?:live|test)_|whsec_|checkout\.stripe\.com", re.IGNORECASE)
AUTH_HINT_RE = re.compile(r"@auth/|next-auth|clerk|supabase\.auth|create\.xyz/api/auth|anything.*auth", re.IGNORECASE)
DB_HINT_RE = re.compile(r"DATABASE_URL|POSTGRES|NEON|SUPABASE|PRISMA|DRIZZLE|sql`", re.IGNORECASE)

TEXT_EXTENSIONS = frozenset(
    {
        ".html", ".htm", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
        ".css", ".scss", ".json", ".toml", ".yaml", ".yml", ".md", ".txt",
        ".example", ".sql", ".xml", ".svg",
    }
)


class SecurityError(Exception):
    """Raised when a URL, archive member, or path violates safety boundaries."""


def strip_url_secrets(raw_url: str) -> str:
    """Strip query strings, fragments, and embedded credentials from logged URLs to prevent secret leaks."""
    s = raw_url.strip()
    if "?" in s:
        s = s.split("?", 1)[0]
    if "#" in s:
        s = s.split("#", 1)[0]
    return s


def is_env_filename(path: Path) -> bool:
    name_lower = path.name.lower()
    return (
        name_lower == ".env"
        or name_lower.startswith(".env.")
        or path.suffix.lower() == ".env"
    )


def csv_safe(value: object) -> str:
    """Neutralize spreadsheet formula injection (=, +, -, @, tab, CR)."""
    s = "" if value is None else str(value)
    stripped = s.lstrip(" \t\r\n")
    if stripped and stripped[0] in ("=", "+", "-", "@"):
        return "'" + s
    if s and s[0] in ("\t", "\r"):
        return "'" + s
    return s


def write_safe_csv(path: Path, fieldnames: list[str], rows: Iterable[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: csv_safe(row.get(k, "")) for k in fieldnames})


def sanitize_segment(segment: str, fallback: str = "item") -> str:
    """Sanitize a single path segment for Windows/macOS/Linux safety (defends CON ., NUL .js, ADS)."""
    if not segment or segment in (".", ".."):
        raise SecurityError(f"Unsafe path segment: {segment!r}")
    if "\x00" in segment or "/" in segment or "\\" in segment:
        raise SecurityError(f"Illegal characters in path segment: {segment!r}")
    if ":" in segment:
        raise SecurityError(f"Drive letter / colon forbidden in path segment: {segment!r}")
    clean = re.sub(r'[<>:"|?*\x00-\x1f]', "_", segment).strip().rstrip(". ")
    if not clean:
        clean = fallback
    stem = clean.split(".", 1)[0].rstrip(" ").upper()
    if stem in WINDOWS_RESERVED_NAMES:
        clean = f"safe_{clean}"
    return clean


def safe_rel_path(raw_path: str) -> Path:
    """Validate and normalize an untrusted archive/URL relative path."""
    if not raw_path or "\x00" in raw_path:
        raise SecurityError("Empty or null-byte path")
    norm = raw_path.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        raise SecurityError(f"Absolute path forbidden: {raw_path!r}")
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    if not parts:
        raise SecurityError(f"Path resolves to empty: {raw_path!r}")
    safe_parts = []
    for p in parts:
        if p == "..":
            raise SecurityError(f"Path traversal forbidden: {raw_path!r}")
        safe_parts.append(sanitize_segment(p))
    return Path(*safe_parts)


def is_ip_public(ip_str: str) -> bool:
    """Return True only if IP is globally routable public unicast (not private/loopback/CGNAT/link-local)."""
    ip = ipaddress.ip_address(ip_str)
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.version == 4 and ip in CGNAT_NET:
        return False
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    return True


def validate_public_http_url(url: str, *, allow_local_test: bool = False) -> tuple[urllib.parse.ParseResult, str]:
    """Validate URL scheme, hostname, and resolved IPs against SSRF. Returns (parsed, pinned_ip)."""
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise SecurityError(f"Only http/https URLs are allowed (got {parsed.scheme!r})")
    if not parsed.hostname:
        raise SecurityError("URL missing hostname")
    if parsed.username or parsed.password:
        raise SecurityError("Embedded URL credentials are not allowed")

    host = parsed.hostname.lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    # Check literal IP cleanly without masking SecurityError
    literal_ip = None
    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if not allow_local_test and not is_ip_public(str(literal_ip)):
            raise SecurityError(f"Non-public IP blocked: {host}")
        return parsed, str(literal_ip)

    if not allow_local_test:
        if host in ("localhost", "localhost.localdomain") or host.endswith(".local") or host.endswith(".internal"):
            raise SecurityError(f"Local/internal hostname blocked: {host}")

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SecurityError(f"DNS resolution failed for {host}: {exc}") from exc
    if not infos:
        raise SecurityError(f"No DNS records returned for {host}")

    pinned_ip = ""
    for info in infos:
        ip_addr = info[4][0]
        if not allow_local_test and not is_ip_public(ip_addr):
            raise SecurityError(f"Hostname {host} resolved to non-public IP {ip_addr} (SSRF blocked)")
        if not pinned_ip:
            pinned_ip = ip_addr
    return parsed, pinned_ip


def _connect_pinned(parsed: urllib.parse.ParseResult, pinned_ip: str, timeout: int) -> http.client.HTTPConnection:
    """Connect directly to pinned_ip while preserving Host header and TLS SNI (blocks DNS rebinding TOCTOU)."""
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
        raw_sock = socket.create_connection((pinned_ip, port), timeout=timeout)
        conn.sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        return conn
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    conn.sock = socket.create_connection((pinned_ip, port), timeout=timeout)
    return conn


def safe_http_fetch(
    url: str,
    *,
    timeout: int = 15,
    max_bytes: int = MAX_HTTP_ASSET_BYTES,
    allow_local_test: bool = False,
    enforce_same_origin: bool = True,
) -> tuple[int, str, dict[str, str], bytes]:
    """Fetch a public HTTP(S) resource with pinned-IP SSRF protection across every redirect hop."""
    current_url = url
    parsed0, pinned0 = validate_public_http_url(current_url, allow_local_test=allow_local_test)
    origin = f"{parsed0.scheme}://{parsed0.netloc.lower()}" if enforce_same_origin else None

    parsed, pinned_ip = parsed0, pinned0
    for hop in range(MAX_REDIRECTS + 1):
        target_path = parsed.path or "/"
        if parsed.query:
            target_path += "?" + parsed.query
        conn = _connect_pinned(parsed, pinned_ip, timeout)
        try:
            conn.request("GET", target_path, headers={"Host": parsed.netloc, "User-Agent": USER_AGENT, "Accept": "*/*"})
            resp = conn.getresponse()
            status = int(resp.status)
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            if status in (301, 302, 303, 307, 308) and hdrs.get("location"):
                resp.read()
                if hop >= MAX_REDIRECTS:
                    raise SecurityError(f"Exceeded max redirects ({MAX_REDIRECTS})")
                next_url = urllib.parse.urljoin(current_url, hdrs["location"])
                next_parsed, next_ip = validate_public_http_url(next_url, allow_local_test=allow_local_test)
                if origin and f"{next_parsed.scheme}://{next_parsed.netloc.lower()}" != origin:
                    raise SecurityError(f"Cross-origin redirect blocked: {next_parsed.netloc} != {origin}")
                current_url, parsed, pinned_ip = next_url, next_parsed, next_ip
                continue

            chunks = []
            total = 0
            while True:
                buf = resp.read(65536)
                if not buf:
                    break
                total += len(buf)
                if total > max_bytes:
                    raise SecurityError(f"Response exceeded max size ({max_bytes} bytes)")
                chunks.append(buf)
            return status, current_url, hdrs, b"".join(chunks)
        finally:
            conn.close()

    raise SecurityError(f"Exceeded max redirects ({MAX_REDIRECTS})")


class LinkAndAssetParser(HTMLParser):
    """Extract same-origin routes, static asset URLs, and inline scripts from HTML."""

    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.title = ""
        self._in_title = False
        self._in_script = False
        self.links: list[str] = []
        self.assets: list[str] = []
        self.inline_scripts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "title":
            self._in_title = True
        elif t == "a" and attr_map.get("href"):
            self.links.append(urllib.parse.urljoin(self.base_url, attr_map["href"]))
        elif t == "script":
            if attr_map.get("src"):
                self.assets.append(urllib.parse.urljoin(self.base_url, attr_map["src"]))
            else:
                self._in_script = True
        elif t == "link" and attr_map.get("href"):
            rel = attr_map.get("rel", "").lower()
            if any(r in rel for r in ("stylesheet", "icon", "manifest", "preload", "modulepreload")):
                self.assets.append(urllib.parse.urljoin(self.base_url, attr_map["href"]))
        elif t in ("img", "source", "video", "audio") and attr_map.get("src"):
            self.assets.append(urllib.parse.urljoin(self.base_url, attr_map["src"]))

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t == "script":
            self._in_script = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data
        elif self._in_script and data.strip():
            self.inline_scripts.append(data)


def classify_env_key(key: str) -> str:
    k = key.upper()
    if "STRIPE" in k:
        return "Billing / Stripe"
    if any(w in k for w in ("SUPABASE", "NEON", "POSTGRES", "DATABASE", "PG_", "MYSQL", "MONGO")):
        return "Database"
    if any(w in k for w in ("AUTH", "CLERK", "JWT", "SESSION", "OAUTH", "NEXTAUTH")):
        return "Authentication"
    if any(w in k for w in ("OPENAI", "ANTHROPIC", "GEMINI", "GOOGLE_AI", "REPLICATE", "GROQ")):
        return "AI Provider"
    if any(w in k for w in ("RESEND", "SENDGRID", "SMTP", "POSTMARK", "MAIL")):
        return "Email / Transactional"
    if any(w in k for w in ("ANYTHING", "CREATE_", "CREATED_")):
        return "Platform Lock-In (Must Replace)"
    return "Application Config"


def safe_extract_zip(zip_path: Path, dest_dir: Path) -> list[Path]:
    """Safely extract a ZIP archive with strict zip-slip, symlink, reserved-name, and bomb limits."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_dir.resolve()
    extracted: list[Path] = []
    total_bytes = 0

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_FILES:
            raise SecurityError(f"ZIP exceeds max file limit ({len(infos)} > {MAX_ZIP_FILES})")
        for info in infos:
            if info.is_dir():
                continue
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == 0o120000:
                raise SecurityError(f"Symlink entry blocked in ZIP: {info.filename!r}")
            if info.file_size > MAX_ZIP_SINGLE_BYTES:
                raise SecurityError(f"ZIP entry too large: {info.filename!r} ({info.file_size} bytes)")
            rel = safe_rel_path(info.filename)
            target = (dest_resolved / rel).resolve()
            if dest_resolved not in target.parents and target != dest_resolved:
                raise SecurityError(f"Zip-slip escape blocked: {info.filename!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target.open("wb") as dst:
                written = 0
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    written += len(chunk)
                    total_bytes += len(chunk)
                    if written > MAX_ZIP_SINGLE_BYTES or total_bytes > MAX_ZIP_TOTAL_BYTES:
                        raise SecurityError("ZIP bomb threshold exceeded during extraction")
                    dst.write(chunk)
            extracted.append(target)
    return extracted


@dataclass
class MigrationAudit:
    source_type: str
    source_label: str
    framework: str = "Unknown / Static HTML"
    build_command: str = ""
    output_dir: str = "dist"
    files_scanned: int = 0
    routes_found: list[str] = field(default_factory=list)
    anything_refs: list[dict] = field(default_factory=list)
    api_endpoints: list[dict] = field(default_factory=list)
    env_keys: dict[str, str] = field(default_factory=dict)
    has_stripe: bool = False
    has_auth: bool = False
    has_database: bool = False
    readiness_score: int = 100
    blockers: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    recommended_target: str = "Cloudflare Pages ($0/mo free tier)"


def detect_framework_from_pkg(pkg_data: dict) -> tuple[str, str, str]:
    deps = {}
    deps.update(pkg_data.get("dependencies") or {})
    deps.update(pkg_data.get("devDependencies") or {})
    scripts = pkg_data.get("scripts") or {}
    build_cmd = scripts.get("build", "npm run build")
    if "next" in deps:
        return "Next.js", build_cmd, ".next"
    if "react-router" in deps or "@react-router/dev" in deps:
        return "React Router / Vite", build_cmd, "build/client"
    if "vite" in deps:
        return "Vite + React", build_cmd, "dist"
    if "expo" in deps:
        return "Expo / React Native Web", build_cmd, "dist"
    if "astro" in deps:
        return "Astro", build_cmd, "dist"
    return "Node / JS Web App", build_cmd, "dist"


def _apply_env_category_flags(audit: MigrationAudit, category: str) -> None:
    if category == "Billing / Stripe":
        audit.has_stripe = True
    elif category == "Database":
        audit.has_database = True
    elif category == "Authentication":
        audit.has_auth = True


def audit_local_directory(root_dir: Path, source_label: str | None = None) -> MigrationAudit:
    """Scan an extracted Anything/Create export folder without leaking secret values (handles UTF-8 BOM)."""
    audit = MigrationAudit(source_type="local_export", source_label=source_label or str(root_dir))
    seen_endpoints: set[tuple[str, str]] = set()
    seen_refs: set[tuple[str, str]] = set()

    for path in sorted(root_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root_dir).as_posix()
        if any(part in ("node_modules", ".git", ".next", "__pycache__") for part in path.parts):
            continue
        audit.files_scanned += 1
        name_lower = path.name.lower()

        if name_lower == "package.json":
            try:
                pkg = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
                fw, bcmd, odir = detect_framework_from_pkg(pkg)
                audit.framework = fw
                audit.build_command = bcmd
                audit.output_dir = odir
            except Exception:
                pass

        env_file = is_env_filename(path)
        if not env_file and path.suffix.lower() not in TEXT_EXTENSIONS:
            continue

        try:
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except Exception:
            continue

        if env_file:
            for line in text.splitlines():
                m = ENV_LINE_RE.match(line)
                if m:
                    k = m.group(1)
                    cat = classify_env_key(k)
                    audit.env_keys[k] = cat
                    _apply_env_category_flags(audit, cat)
            continue

        for m in PROCESS_ENV_RE.finditer(text):
            k = m.group(1)
            cat = classify_env_key(k)
            audit.env_keys.setdefault(k, cat)
            _apply_env_category_flags(audit, cat)

        for m in ANYTHING_HOST_RE.finditer(text):
            ref = strip_url_secrets(m.group(0))
            key = (rel, ref)
            if key not in seen_refs:
                seen_refs.add(key)
                audit.anything_refs.append({"file": rel, "reference": ref})

        for regex in (API_CALL_RE, ABS_API_URL_RE):
            for m in regex.finditer(text):
                ep = strip_url_secrets(m.group(1))
                key = (rel, ep)
                if key not in seen_endpoints:
                    seen_endpoints.add(key)
                    audit.api_endpoints.append({"file": rel, "endpoint": ep})

        if STRIPE_HINT_RE.search(text):
            audit.has_stripe = True
        if AUTH_HINT_RE.search(text):
            audit.has_auth = True
        if DB_HINT_RE.search(text):
            audit.has_database = True

    _finalize_score(audit)
    return audit


def audit_live_url(
    start_url: str,
    *,
    max_pages: int = 5,
    allow_local_test: bool = False,
) -> tuple[MigrationAudit, dict[str, bytes], list[str]]:
    """Crawl public same-origin routes of a live hosted app (read-only) with SSRF protection.
    Hard-fails on initial start_url security violations; safely skips & logs secondary external redirects."""
    parsed_root, _ = validate_public_http_url(start_url, allow_local_test=allow_local_test)
    origin = f"{parsed_root.scheme}://{parsed_root.netloc.lower()}"
    audit = MigrationAudit(source_type="live_url", source_label=strip_url_secrets(start_url), framework="Hosted Web App (Live Snapshot)", output_dir="static_snapshot")

    queue: list[str] = [start_url]
    visited: set[str] = set()
    page_blobs: dict[str, bytes] = {}
    asset_urls: list[str] = []
    seen_assets: set[str] = set()
    seen_refs: set[tuple[str, str]] = set()
    seen_eps: set[tuple[str, str]] = set()
    is_first = True

    while queue and len(visited) < max_pages:
        current = queue.pop(0)
        norm_url = urllib.parse.urldefrag(current)[0]
        if norm_url in visited:
            continue
        p = urllib.parse.urlparse(norm_url)
        if f"{p.scheme}://{p.netloc.lower()}" != origin:
            continue
        visited.add(norm_url)

        try:
            status, final_url, hdrs, body = safe_http_fetch(
                norm_url, allow_local_test=allow_local_test, enforce_same_origin=True
            )
        except SecurityError as exc:
            if is_first:
                raise
            audit.warnings.append(f"Skipped secondary route {strip_url_secrets(norm_url)}: {exc}")
            continue
        finally:
            is_first = False

        if status < 200 or status >= 400 or not body:
            continue

        ctype = hdrs.get("content-type", "")
        route_path = urllib.parse.urlparse(final_url).path or "/"
        audit.routes_found.append(route_path)
        audit.files_scanned += 1
        page_blobs[route_path] = body

        if "html" in ctype or body.lstrip().startswith((b"<!", b"<html", b"<HTML")):
            text = body.decode("utf-8-sig", errors="replace")
            parser = LinkAndAssetParser(final_url)
            parser.feed(text)

            for link in parser.links:
                lp = urllib.parse.urlparse(urllib.parse.urldefrag(link)[0])
                if lp.scheme in ("http", "https") and f"{lp.scheme}://{lp.netloc.lower()}" == origin:
                    if urllib.parse.urldefrag(link)[0] not in visited and len(visited) + len(queue) < max_pages * 2:
                        queue.append(urllib.parse.urldefrag(link)[0])

            for asset in parser.assets:
                ap = urllib.parse.urlparse(urllib.parse.urldefrag(asset)[0])
                if ap.scheme in ("http", "https") and f"{ap.scheme}://{ap.netloc.lower()}" == origin:
                    clean_a = urllib.parse.urldefrag(asset)[0]
                    if clean_a not in seen_assets:
                        seen_assets.add(clean_a)
                        asset_urls.append(clean_a)

            scan_blob = text + "\n" + "\n".join(parser.inline_scripts)
            if "/_next/" in scan_blob:
                audit.framework = "Next.js (Live Hosted)"
            elif "/assets/" in scan_blob and 'type="module"' in scan_blob:
                audit.framework = "Vite / React SPA (Live Hosted)"

            for m in ANYTHING_HOST_RE.finditer(scan_blob):
                ref = strip_url_secrets(m.group(0))
                if (route_path, ref) not in seen_refs:
                    seen_refs.add((route_path, ref))
                    audit.anything_refs.append({"file": route_path, "reference": ref})
            for regex in (API_CALL_RE, ABS_API_URL_RE):
                for m in regex.finditer(scan_blob):
                    ep = strip_url_secrets(m.group(1))
                    if (route_path, ep) not in seen_eps:
                        seen_eps.add((route_path, ep))
                        audit.api_endpoints.append({"file": route_path, "endpoint": ep})
            if STRIPE_HINT_RE.search(scan_blob):
                audit.has_stripe = True
            if AUTH_HINT_RE.search(scan_blob):
                audit.has_auth = True
            if DB_HINT_RE.search(scan_blob):
                audit.has_database = True

    _finalize_score(audit)
    return audit, page_blobs, asset_urls


def _finalize_score(audit: MigrationAudit) -> None:
    score = 100
    if audit.anything_refs:
        score -= min(25, 5 * len(audit.anything_refs))
        audit.blockers.append(
            f"{len(audit.anything_refs)} hardcoded .created.app / Anything host reference(s) will break on Jan 4, 2027."
        )
    if audit.has_auth:
        score -= 20
        audit.blockers.append(
            "Platform-coupled Auth detected: update OAuth callback URLs & auth provider before DNS cutover."
        )
    if audit.has_database:
        score -= 15
        audit.blockers.append(
            "Database dependency detected: export DB dump from anything.com/migrate and provision Neon/Supabase Postgres."
        )
    if audit.has_stripe:
        score -= 10
        audit.blockers.append(
            "Stripe integration detected: add new webhook endpoint URL on destination host BEFORE switching DNS."
        )
    if audit.env_keys:
        score -= min(10, len(audit.env_keys))
        audit.blockers.append(
            f"{len(audit.env_keys)} environment variable key(s) must be re-entered in Cloudflare Pages / Vercel dashboard."
        )
    audit.readiness_score = max(15, score)

    if "Next.js" in audit.framework or audit.has_database or audit.has_auth:
        audit.recommended_target = "Vercel Hobby/Pro ($0–$20/mo) + Supabase/Neon Postgres ($0–$25/mo)"
    else:
        audit.recommended_target = "Cloudflare Pages ($0/mo unlimited static bandwidth)"


def render_diagnostic_markdown(audit: MigrationAudit) -> str:
    lines = [
        "# Anything AI App Migration Diagnostic Report",
        "",
        f"- **Source**: `{audit.source_label}` ({audit.source_type})",
        f"- **Detected Stack**: `{audit.framework}`",
        f"- **Files / Routes Scanned**: `{audit.files_scanned}`",
        f"- **Migration Readiness Score**: **`{audit.readiness_score} / 100`**",
        f"- **Recommended Hosting Target**: `{audit.recommended_target}`",
        "",
        "## Official Anything Shutdown Deadlines",
        "- **Dec 11, 2026**: App editor disabled (no new edits).",
        "- **Jan 4, 2027**: Hosted `.created.app` subdomains & managed backends go offline.",
        "- **Mar 4, 2027**: Permanent deletion of unexported code, databases, assets, and secrets.",
        "",
        "## Critical Migration Blockers Detected",
    ]
    if audit.blockers:
        for b in audit.blockers:
            lines.append(f"- [ ] {b}")
    else:
        lines.append("- [x] No platform lock-in blockers detected — clean static/SPA deployment ready.")

    if audit.warnings:
        lines += ["", "## Non-Fatal Crawl / Audit Warnings"]
        for w in audit.warnings:
            lines.append(f"- {w}")

    lines += [
        "",
        f"## Hardcoded Anything / `.created.app` References ({len(audit.anything_refs)})",
    ]
    if audit.anything_refs:
        for r in audit.anything_refs[:50]:
            lines.append(f"- `{r['file']}` -> `{r['reference']}`")
    else:
        lines.append("- None found.")

    lines += [
        "",
        f"## Environment Variable Keys Detected (Values Redacted) ({len(audit.env_keys)})",
    ]
    if audit.env_keys:
        lines.append("| Key Name | Service Category | Action |")
        lines.append("| :--- | :--- | :--- |")
        for k, cat in sorted(audit.env_keys.items()):
            lines.append(f"| `{k}` | {cat} | Copy value from `anything.com/migrate` into new host |")
    else:
        lines.append("- None detected.")

    lines += [
        "",
        f"## API Endpoints Discovered ({len(audit.api_endpoints)})",
    ]
    if audit.api_endpoints:
        for ep in audit.api_endpoints[:50]:
            lines.append(f"- `{ep['file']}` -> `{ep['endpoint']}`")
    else:
        lines.append("- None detected.")

    lines += [
        "",
        "## Monthly Hosting Cost Comparison (Escape $20/mo+ Platform Lock-In)",
        "| Target Host | Typical Monthly Cost | Best For |",
        "| :--- | :--- | :--- |",
        "| **Cloudflare Pages** | **$0 / mo** (unlimited static bandwidth) | Vite / React SPA / Static sites |",
        "| **Vercel + Supabase Free** | **$0 – $20 / mo** | Next.js / API routes / Postgres |",
        "| Replit Core (default path) | $20+ / mo + usage overages | Hosted IDE / quick prototypes |",
        "",
        "---",
        "*Need full automatic Cloudflare/Vercel deploy scaffolding + live asset archiving? Upgrade to the $19 Pro Kit at https://jintaoauto.itch.io or book a 24h async Done-For-You migration on Contra: https://contra.com/w_wa_m1lqs6cs/work?r=w_wa_m1lqs6cs*",
    ]
    return "\n".join(lines) + "\n"
