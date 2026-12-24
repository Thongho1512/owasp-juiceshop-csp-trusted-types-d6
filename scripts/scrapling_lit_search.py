from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import html
import json
from pathlib import Path
import re
import time
import unicodedata
from urllib.parse import quote, quote_plus, urlparse

from scrapling.fetchers import Fetcher, StealthyFetcher

PREPRINT_DOMAINS = (
    "arxiv.org",
    "biorxiv.org",
    "medrxiv.org",
    "ssrn.com",
    "researchsquare.com",
    "osf.io",
    "preprints.org",
    "techrxiv.org",
)
PREPRINT_VENUE_KEYWORDS = (
    "arxiv",
    "preprint",
    "biorxiv",
    "medrxiv",
    "ssrn",
    "research square",
    "researchsquare",
    "techrxiv",
)
PREPRINT_DOI_PREFIXES = (
    "10.48550/arxiv.",
    "10.2139/ssrn.",
    "10.21203/rs.",
    "10.36227/techrxiv.",
    "10.20944/preprints",
    "10.31219/osf.io/",
    "10.17605/osf.io/",
)
_REPOSITORY_INDICATORS = (
    *PREPRINT_VENUE_KEYWORDS,
    "repository",
    "zenodo",
    "figshare",
    "eprint",
    "working paper",
)
_HAL_WORD_RE = re.compile(r"\bhal\b", re.IGNORECASE)
_OSF_WORD_RE = re.compile(r"\bosf\b", re.IGNORECASE)
_OSF_DOI_RE = re.compile(r"10\.\d+/osf\.io/", re.IGNORECASE)
_DOI_PREFIX_RE = re.compile(r"^(?:https?://(?:dx\.)?doi\.org/|doi:)\s*", re.IGNORECASE)
_VALID_DOI_RE = re.compile(r"^10\.\d{4,9}/\S+$")
_DATED_1101_DOI_RE = re.compile(r"10\.1101/\d{4}\.", re.IGNORECASE)
_TITLE_TAG_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_TITLE_ANTIBOT_RE = re.compile(r"<title[^>]*>\s*(?:just a moment(?:\.\.\.|…)?|access denied)\s*</title>", re.IGNORECASE)
_THESIS_REPO_INDICATORS = ("circle", "thesis", "dissertation")
_SECURITY_WORD_RE = re.compile(
    r"\b(?:xss|csp|owasp|dompurify|sast|dast|asvs|zap|browser|javascript)\b",
    re.IGNORECASE,
)
_SECURITY_PHRASES = (
    "cross-site scripting",
    "content security polic",
    "trusted types",
    "html sanitization",
    "juice shop",
    "web security",
    "web application",
    "vulnerabilit",
    "penetration testing",
    "injection",
)
_REF_SECTION_RE = re.compile(r"^\s*#+\s*.*(?:tài liệu tham khảo|references)", re.IGNORECASE)
_ANY_HEADING_OR_RULE_RE = re.compile(r"^\s*(?:#{1,6}\s+\S|\*{3,}\s*$|-{3,}\s*$|___+\s*$)")
_NUMBERED_REF_RE = re.compile(r"^\s*(\d+)\.\s+(.+)$")
_YEAR_RE = re.compile(r"\((\d{4})\)")
_DOI_IN_TEXT_RE = re.compile(r"(?:DOI:\s*`?|https?://(?:dx\.)?doi\.org/)(10\.\d{4,9}/[^\s`<>]+)", re.IGNORECASE)
_URL_IN_TEXT_RE = re.compile(r"(?:URL:\s*`?)(https?://[^\s`<>]+)`?|(?<!\w)(https?://[^\s`<>]+)", re.IGNORECASE)
_BOLD_AUTHOR_RE = re.compile(r"^\*\*(.+?)\*\*")
_QUOTED_TITLE_RE = re.compile(r'\*?"([^"]+)"\*?')
_STANDARD_DOMAINS = (
    "w3.org",
    "w3c.github.io",
    "owasp.org",
    "web.dev",
    "developer.mozilla.org",
    "developers.google.com",
)
_STANDARD_ORG_KEYWORDS = (
    "world wide web consortium",
    "(w3c)",
    "w3c working draft",
    "w3c editor's draft",
    "open web application security project",
    "(owasp)",
    "owasp foundation",
    "mozilla developer network",
    "(mdn)",
    "mdn web docs",
    "google web fundamentals",
    "google developers",
)
_ANTIBOT_MARKERS = (
    "cf-turnstile",
    "challenges.cloudflare.com",
    "cloudflare turnstile",
    "cf-browser-verification",
    "attention required! | cloudflare",
    "g-recaptcha",
    "h-captcha",
    "hcaptcha.com/1/api.js",
    "data-hcaptcha-sitekey",
    "verify you are human",
    "checking your browser",
    "px-captcha",
    "datadome",
)


@dataclass
class VerificationResult:
    """Outcome of live DOI resolution and anti-bot detection."""

    doi: str
    resolved_url: str
    http_status: int | None
    status: str
    page_title: str
    note: str


@dataclass
class PaperCandidate:
    """Normalized metadata for a peer-reviewed academic paper candidate."""

    title: str
    authors: list[str]
    year: int | None
    venue: str
    doi: str
    url: str
    source: str


def _normalize_doi(doi: str | None) -> str:
    if not doi or not isinstance(doi, str):
        return ""
    return _DOI_PREFIX_RE.sub("", doi.strip())


def is_peer_reviewed_candidate(url: str, doi: str | None, venue: str = "") -> bool:
    """Return True only for candidates with a valid DOI, HTTP(S) URL, and non-preprint venue."""
    if not isinstance(url, str) or not url.strip():
        return False
    if not isinstance(venue, str) or not venue.strip():
        return False

    clean_doi = _normalize_doi(doi)
    if not _VALID_DOI_RE.match(clean_doi):
        return False

    lower_doi = clean_doi.lower()
    lower_url = url.strip().lower()
    if any(lower_doi.startswith(prefix) or prefix in lower_url for prefix in PREPRINT_DOI_PREFIXES):
        return False
    if _OSF_DOI_RE.match(lower_doi) or _OSF_DOI_RE.search(lower_url):
        return False
    if _DATED_1101_DOI_RE.match(lower_doi) or _DATED_1101_DOI_RE.search(lower_url):
        return False

    parsed = urlparse(lower_url)
    host = (parsed.hostname or "").rstrip(".")
    if parsed.scheme not in ("http", "https") or not host:
        return False
    if any(host == domain or host.endswith(f".{domain}") for domain in PREPRINT_DOMAINS):
        return False

    lower_venue = venue.lower()
    if any(keyword in lower_venue for keyword in PREPRINT_VENUE_KEYWORDS) or _OSF_WORD_RE.search(venue):
        return False

    return True


def is_relevant_security_paper(candidate: PaperCandidate) -> bool:
    """Require non-empty authors, non-thesis venue/url, and web/security relevance keywords."""
    if not any(isinstance(a, str) and a.strip() and a.strip().lower() != "unknown" for a in candidate.authors):
        return False
    repo_haystack = f"{candidate.venue} {candidate.url}".lower()
    if any(ind in repo_haystack for ind in _THESIS_REPO_INDICATORS):
        return False
    topic_haystack = f"{candidate.title} {candidate.venue}"
    lowered = topic_haystack.lower()
    return bool(_SECURITY_WORD_RE.search(topic_haystack)) or any(phrase in lowered for phrase in _SECURITY_PHRASES)


def _first_str(value: object) -> str:
    if isinstance(value, list):
        for item in value:
            if isinstance(item, str) and item.strip():
                return item.strip()
        return ""
    return value.strip() if isinstance(value, str) else ""


def _extract_crossref_year(item: dict) -> int | None:
    for field in ("published", "published-print", "published-online", "issued"):
        date_parts = (item.get(field) or {}).get("date-parts")
        if isinstance(date_parts, list) and date_parts and isinstance(date_parts[0], list) and date_parts[0]:
            try:
                return int(date_parts[0][0])
            except (TypeError, ValueError):
                continue
    return None


def _extract_crossref_work(item: dict) -> dict:
    """Extract normalized CrossRef work fields without filtering preprints."""
    authors: list[str] = []
    for author in item.get("author") or []:
        if not isinstance(author, dict):
            continue
        given = str(author.get("given") or "").strip()
        family = str(author.get("family") or "").strip()
        full_name = f"{given} {family}".strip() or str(author.get("name") or "").strip()
        if full_name:
            authors.append(full_name)

    doi = _normalize_doi(item.get("DOI"))
    return {
        "title": _first_str(item.get("title")),
        "authors": authors,
        "year": _extract_crossref_year(item),
        "venue": _first_str(item.get("container-title")),
        "doi": doi,
        "url": (item.get("URL") or (f"https://doi.org/{doi}" if doi else "")).strip(),
        "type": str(item.get("type") or "").lower(),
    }


def parse_crossref_items(payload: dict) -> list[PaperCandidate]:
    """Parse CrossRef works payload into filtered peer-reviewed PaperCandidate records."""
    items = (payload.get("message") or {}).get("items") or []
    candidates: list[PaperCandidate] = []

    for item in items:
        if not isinstance(item, dict):
            continue
        meta = _extract_crossref_work(item)
        if meta["type"] == "posted-content":
            continue
        if not meta["title"] or not is_peer_reviewed_candidate(meta["url"], meta["doi"], meta["venue"]):
            continue

        candidates.append(
            PaperCandidate(
                title=meta["title"],
                authors=meta["authors"],
                year=meta["year"],
                venue=meta["venue"],
                doi=meta["doi"],
                url=meta["url"],
                source="crossref",
            )
        )

    return candidates


def parse_openalex_works(payload: dict) -> list[PaperCandidate]:
    """Parse OpenAlex works payload into filtered peer-reviewed PaperCandidate records."""
    results = payload.get("results") or []
    candidates: list[PaperCandidate] = []

    for work in results:
        if not isinstance(work, dict):
            continue
        if str(work.get("type") or "").lower() == "preprint":
            continue

        doi = _normalize_doi(work.get("doi"))
        title = str(work.get("title") or work.get("display_name") or "").strip()
        primary_loc = work.get("primary_location") or {}
        source_obj = primary_loc.get("source") or {}
        venue = str(source_obj.get("display_name") or "").strip()
        source_type = str(source_obj.get("type") or "").strip().lower()
        url = str(primary_loc.get("landing_page_url") or work.get("doi") or work.get("id") or "").strip()

        if source_type == "repository" and (
            any(ind in venue.lower() for ind in _REPOSITORY_INDICATORS)
            or _HAL_WORD_RE.search(venue)
            or _OSF_WORD_RE.search(venue)
        ):
            continue
        if not title or not is_peer_reviewed_candidate(url, doi, venue):
            continue

        authors: list[str] = []
        for authorship in work.get("authorships") or []:
            if not isinstance(authorship, dict):
                continue
            name = str(((authorship.get("author") or {}).get("display_name")) or "").strip()
            if name:
                authors.append(name)

        raw_year = work.get("publication_year")
        try:
            year = int(raw_year) if raw_year is not None else None
        except (TypeError, ValueError):
            year = None

        candidates.append(
            PaperCandidate(
                title=title,
                authors=authors,
                year=year,
                venue=venue,
                doi=doi,
                url=url,
                source="openalex",
            )
        )

    return candidates


def _is_binary_pdf_response(resp: object) -> bool:
    headers = getattr(resp, "headers", None)
    if isinstance(headers, dict):
        ct = str(headers.get("content-type") or headers.get("Content-Type") or "").lower()
        if "application/pdf" in ct:
            return True
    body = getattr(resp, "body", b"")
    return isinstance(body, bytes) and body.lstrip().startswith(b"%PDF")


def _extract_response_text(resp: object) -> str:
    """Safely extract HTML/text from Scrapling Response (where .text is '' on HTML) or test fakes."""
    if not _is_binary_pdf_response(resp):
        try:
            html_content = getattr(resp, "html_content", "")
            if html_content and str(html_content).strip():
                return str(html_content)
        except UnicodeDecodeError:
            pass

    body = getattr(resp, "body", b"")
    if isinstance(body, bytes) and body:
        return body.decode("utf-8", errors="ignore")
    if isinstance(body, str) and body:
        return body

    get_all_text = getattr(resp, "get_all_text", None)
    if callable(get_all_text):
        try:
            all_text = str(get_all_text() or "")
            if all_text:
                return all_text
        except UnicodeDecodeError:
            pass

    return str(getattr(resp, "text", "") or "")


def _extract_page_title(resp: object, html_text: str) -> str:
    """Extract page <title> from Scrapling Response selectors or raw HTML."""
    if _is_binary_pdf_response(resp):
        return "[PDF document]"

    css_first = getattr(resp, "css_first", None)
    if callable(css_first):
        try:
            node = css_first("title")
            if node is not None:
                raw_title = node.text if hasattr(node, "text") else node
                title = str(raw_title or "").strip()
                if title:
                    return title
        except UnicodeDecodeError:
            pass

    css = getattr(resp, "css", None)
    if callable(css):
        try:
            sel = css("title::text")
            get_fn = getattr(sel, "get", None)
            if callable(get_fn):
                title = str(get_fn() or "").strip()
                if title:
                    return title
        except UnicodeDecodeError:
            pass

    match = _TITLE_TAG_RE.search(html_text)
    if match:
        return " ".join(html.unescape(match.group(1)).split())
    return ""


def _extract_json(resp: object) -> dict:
    json_fn = getattr(resp, "json", None)
    if callable(json_fn):
        return json_fn()
    return json.loads(_extract_response_text(resp))


def detect_antibot_block(status_code: int, html_text: str) -> str | None:
    """Return a non-empty reason if status or body indicates CAPTCHA, rate limit, or anti-bot block."""
    if status_code in (403, 429):
        return f"HTTP {status_code}"
    if not html_text:
        return None

    lowered = html_text.lower()
    for marker in _ANTIBOT_MARKERS:
        if marker in lowered:
            return f"Anti-bot/CAPTCHA detected ({marker})"
    if _TITLE_ANTIBOT_RE.search(html_text):
        return "Anti-bot challenge page title detected"
    return None


def _build_result_from_response(
    clean_doi: str,
    resp: object,
    fallback_url: str,
    source_label: str,
) -> tuple[VerificationResult, str | None]:
    status_code = int(getattr(resp, "status", 0) or 0)
    resolved_url = str(getattr(resp, "url", fallback_url) or fallback_url)
    html_text = _extract_response_text(resp)
    page_title = _extract_page_title(resp, html_text)

    if status_code in (404, 410):
        return VerificationResult(clean_doi, resolved_url, status_code, "NOT_FOUND", page_title, f"HTTP {status_code}"), None

    block_reason = detect_antibot_block(status_code, html_text)
    if block_reason is not None:
        return VerificationResult(clean_doi, resolved_url, status_code, "BLOCKED_ANTIBOT", page_title, block_reason), block_reason

    if status_code == 202 and not page_title:
        interstitial_reason = "HTTP 202 empty-title WAF/JS interstitial"
        return VerificationResult(clean_doi, resolved_url, status_code, "BLOCKED_ANTIBOT", page_title, interstitial_reason), interstitial_reason

    if 200 <= status_code < 400:
        return VerificationResult(clean_doi, resolved_url, status_code, "VERIFIED", page_title, f"Verified via {source_label}"), None

    return VerificationResult(clean_doi, resolved_url, status_code, "NETWORK_ERROR", page_title, f"Unexpected HTTP {status_code}"), None


def _fetch_with_stealth_fallback(
    identifier: str,
    target_url: str,
    fetcher=None,
    stealth_fetcher=None,
    request_delay: float = 0.0,
) -> VerificationResult:
    """Fetch target_url with Fetcher, falling back once to StealthyFetcher on anti-bot blocks (never solving CAPTCHAs)."""
    active_fetcher = fetcher or Fetcher
    active_stealth = stealth_fetcher or StealthyFetcher

    try:
        resp = active_fetcher.get(target_url, timeout=15)
    except Exception as exc:
        return VerificationResult(identifier, target_url, None, "NETWORK_ERROR", "", str(exc))

    result, block_reason = _build_result_from_response(identifier, resp, target_url, "Fetcher")
    if block_reason is None:
        return result

    if request_delay > 0:
        time.sleep(request_delay)

    fallback_url = result.resolved_url or target_url
    try:
        # Never set solve_cloudflare=True or attempt to bypass/solve CAPTCHAs.
        stealth_resp = active_stealth.fetch(fallback_url, headless=True, disable_resources=True, timeout=30000)
    except Exception as exc:
        return VerificationResult(
            identifier,
            fallback_url,
            result.http_status,
            "BLOCKED_ANTIBOT",
            result.page_title,
            f"{block_reason}; stealth fallback failed: {exc}",
        )

    stealth_result, _ = _build_result_from_response(identifier, stealth_resp, fallback_url, "StealthyFetcher")
    return stealth_result


def verify_doi_with_scrapling(
    doi: str,
    fetcher=None,
    stealth_fetcher=None,
    request_delay: float = 0.0,
) -> VerificationResult:
    """Verify a DOI via Scrapling Fetcher, falling back once to StealthyFetcher on anti-bot blocks (never solving CAPTCHAs)."""
    clean_doi = _normalize_doi(doi)
    if not clean_doi or not _VALID_DOI_RE.match(clean_doi):
        return VerificationResult(clean_doi or (doi or ""), "", None, "NOT_FOUND", "", "Invalid or empty DOI")

    return _fetch_with_stealth_fallback(
        clean_doi,
        f"https://doi.org/{clean_doi}",
        fetcher=fetcher,
        stealth_fetcher=stealth_fetcher,
        request_delay=request_delay,
    )


def search_literature_with_scrapling(
    queries: list[str],
    max_per_query: int = 10,
    fetcher=None,
    stealth_fetcher=None,
    request_delay: float = 0.0,
) -> dict:
    """Search CrossRef & OpenAlex via Scrapling, filter preprints/off-topic hits, deduplicate by DOI, and verify live DOIs."""
    active_fetcher = fetcher or Fetcher
    active_stealth = stealth_fetcher or StealthyFetcher

    seen_dois: set[str] = set()
    candidates: list[PaperCandidate] = []
    filtered_off_topic = 0
    blocked_domains: set[str] = set()
    issues: list[str] = []
    has_made_request = False

    def _pace_request() -> None:
        nonlocal has_made_request
        if has_made_request and request_delay > 0:
            time.sleep(request_delay)
        has_made_request = True

    def _record_blocked_domain(url: str) -> None:
        host = (urlparse(url).hostname or "").rstrip(".")
        if host:
            blocked_domains.add(host)

    for raw_query in queries:
        query = raw_query.strip()
        if not query:
            continue
        encoded_query = quote_plus(query)
        endpoints = (
            ("crossref", f"https://api.crossref.org/works?query={encoded_query}&rows={max_per_query}", parse_crossref_items),
            ("openalex", f"https://api.openalex.org/works?search={encoded_query}&per-page={max_per_query}", parse_openalex_works),
        )
        for source_name, api_url, parser in endpoints:
            _pace_request()
            try:
                resp = active_fetcher.get(api_url, timeout=15)
            except Exception as exc:
                issues.append(f"{source_name} request error for {query!r}: {exc}")
                continue

            status_code = int(getattr(resp, "status", 0) or 0)
            resp_url = str(getattr(resp, "url", api_url) or api_url)
            raw_text = _extract_response_text(resp)

            if status_code < 200 or status_code >= 400:
                block_reason = detect_antibot_block(status_code, raw_text)
                if block_reason is not None:
                    _record_blocked_domain(resp_url)
                    issues.append(f"BLOCKED_ANTIBOT on {source_name} ({resp_url}): {block_reason}")
                else:
                    issues.append(f"{source_name} HTTP {status_code} for {query!r}")
                continue

            try:
                payload = _extract_json(resp)
            except Exception as exc:
                block_reason = detect_antibot_block(status_code, raw_text)
                if block_reason is not None:
                    _record_blocked_domain(resp_url)
                    issues.append(f"BLOCKED_ANTIBOT on {source_name} ({resp_url}): {block_reason}")
                else:
                    issues.append(f"{source_name} JSON parse error for {query!r}: {exc}")
                continue

            for candidate in parser(payload):
                norm_doi = _normalize_doi(candidate.doi).lower()
                if not norm_doi or norm_doi in seen_dois:
                    continue
                seen_dois.add(norm_doi)
                if not is_relevant_security_paper(candidate):
                    filtered_off_topic += 1
                    continue
                candidates.append(candidate)

    if filtered_off_topic > 0:
        issues.append(f"FILTERED_OFF_TOPIC: excluded {filtered_off_topic} off-topic/authorless/thesis candidates")

    verifications: dict[str, VerificationResult] = {}
    verified_candidates: list[PaperCandidate] = []
    for candidate in candidates:
        _pace_request()
        vres = verify_doi_with_scrapling(
            candidate.doi,
            fetcher=active_fetcher,
            stealth_fetcher=active_stealth,
            request_delay=request_delay,
        )
        verifications[candidate.doi] = vres
        if vres.status == "VERIFIED":
            target_url = vres.resolved_url or candidate.url
            if is_peer_reviewed_candidate(target_url, candidate.doi, candidate.venue):
                verified_candidates.append(candidate)
            else:
                issues.append(
                    f"REJECTED_PREPRINT_REDIRECT for DOI {candidate.doi} ({target_url}): "
                    "resolved URL failed peer-review/preprint filter"
                )
        else:
            if vres.status == "BLOCKED_ANTIBOT":
                _record_blocked_domain(vres.resolved_url or candidate.url)
            issues.append(f"{vres.status} for DOI {candidate.doi} ({vres.resolved_url or candidate.url}): {vres.note}")

    return {
        "candidates": candidates,
        "verified_candidates": verified_candidates,
        "verifications": verifications,
        "blocked_domains": sorted(blocked_domains),
        "filtered_off_topic": filtered_off_topic,
        "issues": issues,
    }


def _clean_ref_authors(raw_authors: str) -> list[str]:
    cleaned = re.sub(r"\bet\s+al\.?", "", raw_authors, flags=re.IGNORECASE).strip(" .,;")
    parts = re.split(r"\s*,\s*|\s+\band\b\s+", cleaned)
    return [p.strip(" .") for p in parts if p.strip(" .")]


def extract_markdown_references(md_path: str) -> list[dict]:
    """Extract numbered reference entries from the References section of a Markdown report."""
    lines = Path(md_path).read_text(encoding="utf-8").splitlines()
    in_refs = False
    refs: list[dict] = []

    for line in lines:
        if not in_refs:
            if _REF_SECTION_RE.match(line):
                in_refs = True
            continue

        if _ANY_HEADING_OR_RULE_RE.match(line):
            break

        m = _NUMBERED_REF_RE.match(line)
        if not m:
            continue

        index = int(m.group(1))
        body = m.group(2).strip()

        authors_raw = ""
        if bold_m := _BOLD_AUTHOR_RE.match(body):
            authors_raw = bold_m.group(1)
        elif year_m := _YEAR_RE.search(body):
            authors_raw = body[: year_m.start()].strip()

        year_m = _YEAR_RE.search(body)
        year = int(year_m.group(1)) if year_m else None

        title_m = _QUOTED_TITLE_RE.search(body)
        title = title_m.group(1).strip().rstrip(".") if title_m else ""

        doi_m = _DOI_IN_TEXT_RE.search(body)
        doi = _normalize_doi(doi_m.group(1).rstrip(".,);`")) if doi_m else ""

        url = ""
        for url_m in _URL_IN_TEXT_RE.finditer(body):
            candidate_url = (url_m.group(1) or url_m.group(2) or "").rstrip(".,);`")
            if candidate_url and "doi.org/" not in candidate_url.lower():
                url = candidate_url
                break

        venue = ""
        if title_m:
            tail = body[title_m.end() :].lstrip(" .,*")
            tail = re.split(r"\b(?:DOI|URL):\s*", tail, maxsplit=1, flags=re.IGNORECASE)[0]
            venue = tail.replace("*", "").strip(" .,;")

        refs.append(
            {
                "index": index,
                "raw": line.strip(),
                "authors": _clean_ref_authors(authors_raw) if authors_raw else [],
                "year": year,
                "title": title,
                "venue": venue,
                "doi": doi,
                "url": url,
            }
        )

    return refs


def _is_standard_web_doc(ref: dict) -> bool:
    if ref.get("doi"):
        return False
    host = (urlparse(ref.get("url") or "").hostname or "").lower().rstrip(".")
    if any(host == d or host.endswith(f".{d}") for d in _STANDARD_DOMAINS):
        return True
    haystack = " ".join([*(ref.get("authors") or []), ref.get("venue") or ""]).lower()
    return any(kw in haystack for kw in _STANDARD_ORG_KEYWORDS)


def _normalize_ascii(text: str) -> str:
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii").lower()


def _author_key(name: str) -> tuple[str, str]:
    tokens = re.findall(r"[a-z]+", _normalize_ascii(name))
    if not tokens:
        return ("", "")
    if len(tokens) == 1:
        return ("", tokens[0])
    return (tokens[0][0], tokens[-1])


def _compare_authors(cited_authors: list[str], cr_authors: list[str]) -> list[str]:
    if not cited_authors or not cr_authors:
        return []
    cr_keys = [_author_key(a) for a in cr_authors]
    mismatches: list[str] = []
    for cited in cited_authors:
        c_first, c_last = _author_key(cited)
        if not c_last:
            continue
        matched = any(
            cr_last == c_last and (not c_first or not cr_first or cr_first == c_first)
            for cr_first, cr_last in cr_keys
        )
        if not matched:
            mismatches.append(f"AUTHOR_MISMATCH: cited '{cited}' not found in CrossRef authors ({', '.join(cr_authors)})")
    return mismatches


def _title_tokens(title: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]{2,}", _normalize_ascii(title)))


def _title_similarity(title_a: str, title_b: str) -> float:
    a = _title_tokens(title_a)
    b = _title_tokens(title_b)
    if not a or not b:
        return 0.0
    overlap = len(a & b)
    if overlap < 2 and a != b:
        return 0.0
    return overlap / len(a | b)


def _fetch_crossref_json(url: str, fetcher) -> tuple[dict | None, str | None]:
    try:
        resp = fetcher.get(url, timeout=15)
    except Exception as exc:
        return None, f"NETWORK_ERROR querying CrossRef ({url}): {exc}"

    status_code = int(getattr(resp, "status", 0) or 0)
    raw_text = _extract_response_text(resp)
    if status_code == 404:
        return None, f"NOT_FOUND on CrossRef ({url})"
    if status_code < 200 or status_code >= 400:
        block_reason = detect_antibot_block(status_code, raw_text)
        if block_reason:
            return None, f"BLOCKED_ANTIBOT on CrossRef ({url}): {block_reason}"
        return None, f"CrossRef HTTP {status_code} ({url})"

    try:
        return _extract_json(resp), None
    except Exception as exc:
        return None, f"CrossRef JSON parse error ({url}): {exc}"


def _compare_metadata_with_crossref(ref: dict, cr_meta: dict) -> list[str]:
    issues: list[str] = []
    if ref.get("title") and cr_meta.get("title") and _title_similarity(ref["title"], cr_meta["title"]) < 0.6:
        issues.append(f"TITLE_MISMATCH: cited '{ref['title']}' vs CrossRef '{cr_meta['title']}'")
    issues.extend(_compare_authors(ref.get("authors") or [], cr_meta.get("authors") or []))
    cr_year = cr_meta.get("year")
    ref_year = ref.get("year")
    if ref_year and cr_year and abs(ref_year - cr_year) > 1:
        issues.append(f"YEAR_MISMATCH: cited {ref_year} vs CrossRef {cr_year}")
    return issues


def audit_markdown_references(
    md_path: str,
    fetcher=None,
    stealth_fetcher=None,
    request_delay: float = 0.0,
) -> list[dict]:
    """Audit references in a Markdown report against CrossRef metadata and live Scrapling verification."""
    active_fetcher = fetcher or Fetcher
    active_stealth = stealth_fetcher or StealthyFetcher
    results: list[dict] = []

    for idx, ref in enumerate(extract_markdown_references(md_path)):
        if idx > 0 and request_delay > 0:
            time.sleep(request_delay)
        issues: list[str] = []
        suggested_doi = ""
        crossref_match: dict | None = None
        verification: VerificationResult | None = None
        is_standard = _is_standard_web_doc(ref)

        if ref["doi"]:
            verification = verify_doi_with_scrapling(
                ref["doi"],
                fetcher=active_fetcher,
                stealth_fetcher=active_stealth,
                request_delay=request_delay,
            )
            if request_delay > 0:
                time.sleep(request_delay)
            payload, cr_err = _fetch_crossref_json(
                f"https://api.crossref.org/works/{quote(ref['doi'], safe='/')}",
                active_fetcher,
            )
            if cr_err:
                issues.append(cr_err)
            elif payload and isinstance(payload.get("message"), dict):
                crossref_match = _extract_crossref_work(payload["message"])
                issues.extend(_compare_metadata_with_crossref(ref, crossref_match))

            if verification.status != "VERIFIED":
                issues.append(f"{verification.status} for DOI {ref['doi']} ({verification.resolved_url}): {verification.note}")
        elif is_standard:
            if ref["url"]:
                verification = _fetch_with_stealth_fallback(
                    ref["url"],
                    ref["url"],
                    fetcher=active_fetcher,
                    stealth_fetcher=active_stealth,
                    request_delay=request_delay,
                )
                if verification.status != "VERIFIED":
                    issues.append(f"{verification.status} for URL {ref['url']}: {verification.note}")
        else:
            issues.append("MISSING_DOI")
            if ref["title"]:
                query_url = f"https://api.crossref.org/works?query.title={quote_plus(ref['title'])}&rows=10"
                payload, cr_err = _fetch_crossref_json(query_url, active_fetcher)
                if cr_err:
                    issues.append(cr_err)
                elif payload:
                    items = (payload.get("message") or {}).get("items") or []
                    best_meta = None
                    best_score = 0.0
                    cited_authors = ref.get("authors") or []
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        meta = _extract_crossref_work(item)
                        if not is_peer_reviewed_candidate(meta["url"], meta["doi"], meta["venue"]):
                            continue
                        title_score = _title_similarity(ref["title"], meta["title"])
                        if title_score < 0.6:
                            continue
                        author_hits = max(0, len(cited_authors) - len(_compare_authors(cited_authors, meta["authors"])))
                        author_bonus = 0.25 * (author_hits / len(cited_authors)) if cited_authors else 0.0
                        year_bonus = 0.05 if ref.get("year") and ref.get("year") == meta.get("year") else 0.0
                        score = title_score + author_bonus + year_bonus
                        if score > best_score:
                            best_score = score
                            best_meta = meta

                    if best_meta:
                        crossref_match = best_meta
                        suggested_doi = best_meta["doi"]
                        issues.extend(_compare_metadata_with_crossref(ref, best_meta))
                        verification = verify_doi_with_scrapling(
                            suggested_doi,
                            fetcher=active_fetcher,
                            stealth_fetcher=active_stealth,
                            request_delay=request_delay,
                        )
                        if verification.status != "VERIFIED":
                            issues.append(
                                f"{verification.status} for suggested DOI {suggested_doi} "
                                f"({verification.resolved_url}): {verification.note}"
                            )
                    else:
                        issues.append("CROSSREF_NO_MATCH: No matching peer-reviewed DOI found in CrossRef")

        if is_standard and not issues:
            status = "STANDARD_DOC"
        elif verification and not issues:
            status = verification.status
        elif (
            verification
            and verification.status != "VERIFIED"
            and all(i.startswith(("BLOCKED_ANTIBOT", "NOT_FOUND", "NETWORK_ERROR")) for i in issues)
        ):
            status = verification.status
        elif issues and all(i.startswith("BLOCKED_ANTIBOT") for i in issues):
            status = "BLOCKED_ANTIBOT"
        elif issues:
            status = "ISSUE_FOUND"
        else:
            status = "VERIFIED"

        results.append(
            {
                **ref,
                "is_standard_doc": is_standard,
                "status": status,
                "issues": issues,
                "suggested_doi": suggested_doi,
                "crossref_match": crossref_match,
                "verification": asdict(verification) if verification else None,
            }
        )

    return results


def _render_markdown_report(report_data: dict) -> str:
    lines: list[str] = [
        "# Verified Peer-Reviewed Literature & Reference Audit Report",
        "",
        "## Summary",
        f"- **Queries executed:** {len(report_data['queries'])}",
        f"- **Verified peer-reviewed papers (0 arXiv/preprints):** {len(report_data['verified_papers'])}",
        f"- **Filtered off-topic / authorless / thesis candidates:** {report_data.get('filtered_off_topic', 0)}",
        f"- **Unverified / blocked candidate DOIs:** {len(report_data['unverified_candidates'])}",
        f"- **Audited report references:** {len(report_data['audited_references'])}",
        f"- **Blocked domains encountered:** {', '.join(report_data['blocked_domains']) or 'None'}",
        "",
        "## 1. Newly Discovered Peer-Reviewed Papers (Verified DOIs)",
        "",
    ]
    if not report_data["verified_papers"]:
        lines.append("_No newly verified papers._")
    else:
        for idx, p in enumerate(report_data["verified_papers"], 1):
            authors = ", ".join(p["authors"][:4]) + (" et al." if len(p["authors"]) > 4 else "")
            lines.append(
                f"{idx}. **{authors or 'Unknown'}** ({p.get('year') or 'n.d.'}). "
                f"*\"{p['title']}\"*. *{p['venue']}*. DOI: `{p['doi']}` "
                f"([resolved]({p['verification']['resolved_url']}), HTTP {p['verification']['http_status']})"
            )

    lines.extend(["", "### Unverified / Blocked Candidate DOIs", ""])
    if not report_data["unverified_candidates"]:
        lines.append("_None._")
    else:
        for c in report_data["unverified_candidates"]:
            v = c["verification"]
            lines.append(
                f"- `{c['doi']}` — *{c['title']}* ({c['venue']}): "
                f"**{v['status']}** (`{v['resolved_url']}` — {v['note']})"
            )

    lines.extend(["", "## 2. Audit of Existing References in Report", ""])
    if not report_data["audited_references"]:
        lines.append("_No report audited._")
    else:
        for ref in report_data["audited_references"]:
            lines.append(f"### [{ref['index']}] {ref['title'] or ref['raw']}")
            lines.append(f"- **Audit Status:** `{ref['status']}`")
            lines.append(f"- **Cited Authors:** {', '.join(ref['authors']) or 'N/A'}")
            lines.append(f"- **Cited DOI / URL:** `{ref['doi'] or ref['url'] or 'None'}`")
            if ref["suggested_doi"]:
                lines.append(f"- **Suggested CrossRef DOI:** `{ref['suggested_doi']}`")
            if ref["crossref_match"]:
                cm = ref["crossref_match"]
                lines.append(
                    f"- **CrossRef Authoritative Metadata:** {', '.join(cm.get('authors') or [])} "
                    f"({cm.get('year')}) — *{cm.get('title')}* ({cm.get('venue')})"
                )
            if ref["verification"]:
                v = ref["verification"]
                lines.append(
                    f"- **Live Scrapling Verification:** `{v['status']}` "
                    f"(HTTP {v['http_status']}, `{v['resolved_url']}`, note: {v['note']})"
                )
            if ref["issues"]:
                lines.append("- **Issues Flagged:**")
                for issue in ref["issues"]:
                    lines.append(f"  - {issue}")
            else:
                lines.append("- **Issues Flagged:** None")
            lines.append("")

    lines.extend(["## 3. Scrapling Anti-Bot, CAPTCHA & Network Issues Log", ""])
    if not report_data["issues"]:
        lines.append("_No issues encountered._")
    else:
        for issue in report_data["issues"]:
            lines.append(f"- {issue}")

    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Search peer-reviewed literature and audit Markdown references using Scrapling.")
    parser.add_argument("--audit-report", help="Path to Markdown report containing numbered references to audit.")
    parser.add_argument("--queries", nargs="+", default=[], help="Academic search queries.")
    parser.add_argument("--out-dir", default="docs", help="Output directory for JSON and Markdown reports.")
    parser.add_argument("--max-per-query", type=int, default=10, help="Max results per API per query.")
    parser.add_argument(
        "--request-delay",
        type=float,
        default=0.25,
        help="Delay in seconds between consecutive network requests (default: 0.25).",
    )
    args = parser.parse_args(argv)

    search_res = (
        search_literature_with_scrapling(
            args.queries,
            max_per_query=args.max_per_query,
            request_delay=args.request_delay,
        )
        if args.queries
        else {
            "candidates": [],
            "verified_candidates": [],
            "verifications": {},
            "blocked_domains": [],
            "filtered_off_topic": 0,
            "issues": [],
        }
    )
    audited_refs = (
        audit_markdown_references(args.audit_report, request_delay=args.request_delay)
        if args.audit_report
        else []
    )

    verified_dois = {c.doi for c in search_res["verified_candidates"]}
    verified_papers = [
        {**asdict(c), "verification": asdict(search_res["verifications"][c.doi])}
        for c in search_res["verified_candidates"]
    ]
    unverified_candidates = [
        {**asdict(c), "verification": asdict(search_res["verifications"][c.doi])}
        for c in search_res["candidates"]
        if c.doi not in verified_dois
    ]

    blocked_domains = set(search_res["blocked_domains"])
    all_issues = list(search_res["issues"])
    for ref in audited_refs:
        v = ref.get("verification")
        if v and v.get("status") == "BLOCKED_ANTIBOT":
            host = (urlparse(v.get("resolved_url") or "").hostname or "").rstrip(".")
            if host:
                blocked_domains.add(host)
        for issue in ref.get("issues") or []:
            if issue.startswith(("BLOCKED_ANTIBOT", "NOT_FOUND", "NETWORK_ERROR")):
                all_issues.append(f"Ref [{ref['index']}] {issue}")

    report_data = {
        "queries": list(args.queries),
        "verified_papers": verified_papers,
        "filtered_off_topic": search_res.get("filtered_off_topic", 0),
        "unverified_candidates": unverified_candidates,
        "audited_references": audited_refs,
        "blocked_domains": sorted(blocked_domains),
        "issues": all_issues,
    }

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "verified_references_report.json").write_text(
        json.dumps(report_data, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (out_dir / "verified_references_report.md").write_text(
        _render_markdown_report(report_data), encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
