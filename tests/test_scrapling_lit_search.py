import json
from pathlib import Path
import sys
from types import SimpleNamespace

from scrapling.engines.toolbelt.custom import Response as ScraplingResponse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.scrapling_lit_search import (
    PaperCandidate,
    VerificationResult,
    audit_markdown_references,
    detect_antibot_block,
    extract_markdown_references,
    is_peer_reviewed_candidate,
    main,
    parse_crossref_items,
    parse_openalex_works,
    search_literature_with_scrapling,
    verify_doi_with_scrapling,
)


def test_filter_rejects_arxiv_and_preprints():
    assert is_peer_reviewed_candidate("https://arxiv.org/abs/2401.00001", None) is False
    assert is_peer_reviewed_candidate("https://doi.org/10.48550/arXiv.2401.00001", "10.48550/arXiv.2401.00001") is False
    assert is_peer_reviewed_candidate("https://dl.acm.org/doi/10.1145/2976749.2978363", "10.1145/2976749.2978363", "CCS '16") is True


def test_filter_rejects_all_preprint_domains_venues_and_invalid_dois():
    preprint_urls = [
        "https://www.biorxiv.org/content/10.1101/2024.01.01.123456v1",
        "https://medrxiv.org/content/10.1101/2024.01.01.123456v1",
        "https://papers.ssrn.com/sol3/papers.cfm?abstract_id=1234567",
        "https://www.researchsquare.com/article/rs-12345/v1",
        "https://osf.io/preprints/socarxiv/abcde",
        "https://www.preprints.org/manuscript/202401.0001/v1",
        "https://www.techrxiv.org/doi/full/10.36227/techrxiv.12345",
    ]
    for url in preprint_urls:
        assert is_peer_reviewed_candidate(url, "10.1234/example.1", "Some Journal") is False

    assert is_peer_reviewed_candidate("https://example.org/paper", "10.1234/example.2", "arXiv e-prints") is False
    assert is_peer_reviewed_candidate("https://example.org/paper", "10.1234/example.3", "Journal Preprint Server") is False

    assert is_peer_reviewed_candidate("https://dl.acm.org/doi/10.1145/12345", None, "CCS '24") is False
    assert is_peer_reviewed_candidate("https://dl.acm.org/doi/10.1145/12345", "", "CCS '24") is False
    assert is_peer_reviewed_candidate("https://dl.acm.org/doi/10.1145/12345", "invalid-doi", "CCS '24") is False
    assert is_peer_reviewed_candidate("https://doi.org/10.2139/ssrn.1234567", "10.2139/ssrn.1234567", "SSRN Electronic Journal") is False

    # Empty, whitespace, or non-string venue must be rejected
    assert is_peer_reviewed_candidate("https://dl.acm.org/doi/10.1145/2976749.2978363", "10.1145/2976749.2978363") is False
    assert is_peer_reviewed_candidate("https://dl.acm.org/doi/10.1145/2976749.2978363", "10.1145/2976749.2978363", "") is False
    assert is_peer_reviewed_candidate("https://dl.acm.org/doi/10.1145/2976749.2978363", "10.1145/2976749.2978363", "   ") is False
    assert is_peer_reviewed_candidate("https://dl.acm.org/doi/10.1145/2976749.2978363", "10.1145/2976749.2978363", None) is False  # type: ignore[arg-type]

    # Empty or scheme-less URL must be rejected
    assert is_peer_reviewed_candidate("", "10.1145/2976749.2978363", "CCS '16") is False
    assert is_peer_reviewed_candidate("dl.acm.org/doi/10.1145/2976749.2978363", "10.1145/2976749.2978363", "CCS '16") is False

    # doi.org links for bioRxiv / medRxiv / Research Square / TechRxiv / OSF
    assert is_peer_reviewed_candidate("https://doi.org/10.1101/2024.01.15.575678", "10.1101/2024.01.15.575678", "Cold Spring Harbor Laboratory") is False
    assert is_peer_reviewed_candidate("https://doi.org/10.1101/123456", "10.1101/123456", "bioRxiv") is False
    assert is_peer_reviewed_candidate("https://doi.org/10.1101/654321", "10.1101/654321", "medRxiv") is False
    assert is_peer_reviewed_candidate("https://doi.org/10.21203/rs.3.rs-12345/v1", "10.21203/rs.3.rs-12345/v1", "Research Square") is False
    assert is_peer_reviewed_candidate("https://doi.org/10.36227/techrxiv.99999", "10.36227/techrxiv.99999", "TechRxiv") is False
    assert is_peer_reviewed_candidate("https://doi.org/10.17605/osf.io/abcde", "10.17605/osf.io/abcde", "OSF") is False


def test_parse_crossref_items_extracts_metadata_and_filters_preprints():
    sample = {
        "message": {
            "items": [
                {
                    "title": ["CSP Is Dead, Long Live CSP!"],
                    "author": [
                        {"given": "Lukas", "family": "Weichselbaum"},
                        {"given": None, "family": "Janc"},
                        {"given": "Michele", "family": None},
                    ],
                    "DOI": "10.1145/2976749.2978363",
                    "URL": "https://doi.org/10.1145/2976749.2978363",
                    "container-title": ["CCS '16"],
                    "published": {"date-parts": [[2016]]},
                },
                {
                    "title": ["Preprint X"],
                    "DOI": "10.48550/arXiv.2305.00001",
                    "URL": "https://arxiv.org/abs/2305.00001",
                    "published": {"date-parts": [[2023]]},
                },
            ]
        }
    }
    res = parse_crossref_items(sample)
    assert len(res) == 1
    assert isinstance(res[0], PaperCandidate)
    assert res[0].doi == "10.1145/2976749.2978363"
    assert res[0].year == 2016
    assert res[0].authors == ["Lukas Weichselbaum", "Janc", "Michele"]
    assert res[0].venue == "CCS '16"
    assert res[0].source == "crossref"


def test_parse_openalex_works_extracts_metadata_and_filters_preprints():
    sample = {
        "results": [
            {
                "id": "https://openalex.org/W2551234567",
                "title": "Why Johnny Can't Write CSP",
                "doi": "https://doi.org/10.1145/3133956.3134000",
                "publication_year": 2017,
                "type": "article",
                "authorships": [
                    {"author": {"display_name": "Stefano Calzavara"}},
                    {"author": {"display_name": "Alvise Rabitti"}},
                ],
                "primary_location": {
                    "landing_page_url": "https://dl.acm.org/doi/10.1145/3133956.3134000",
                    "source": {"display_name": "ACM CCS 2017", "type": "conference"},
                },
            },
            {
                "id": "https://openalex.org/W9999999991",
                "title": "Some Preprint Paper",
                "doi": "https://doi.org/10.48550/arXiv.2401.11111",
                "publication_year": 2024,
                "type": "preprint",
                "authorships": [{"author": {"display_name": "Jane Doe"}}],
                "primary_location": {
                    "landing_page_url": "https://arxiv.org/abs/2401.11111",
                    "source": {"display_name": "arXiv (Cornell University)", "type": "repository"},
                },
            },
            {
                "id": "https://openalex.org/W9999999992",
                "title": "No DOI Paper",
                "doi": None,
                "publication_year": 2022,
                "type": "article",
                "authorships": [],
                "primary_location": {
                    "landing_page_url": "https://example.edu/paper.pdf",
                    "source": {"display_name": "Workshop on Web Security", "type": "conference"},
                },
            },
            {
                "id": "https://openalex.org/W9999999993",
                "title": "TechRxiv Preprint",
                "doi": "https://doi.org/10.36227/techrxiv.99999",
                "publication_year": 2023,
                "type": "article",
                "authorships": [],
                "primary_location": {
                    "landing_page_url": "https://www.techrxiv.org/articles/preprint/99999",
                    "source": {"display_name": "TechRxiv", "type": "repository"},
                },
            },
            {
                "id": "https://openalex.org/W9999999994",
                "title": "Repository Paper",
                "doi": "https://doi.org/10.5281/zenodo.1234567",
                "publication_year": 2024,
                "type": "article",
                "authorships": [],
                "primary_location": {
                    "landing_page_url": "https://doi.org/10.5281/zenodo.1234567",
                    "source": {"display_name": "Zenodo Repository", "type": "repository"},
                },
            },
            {
                "id": "https://openalex.org/W9999999995",
                "title": "bioRxiv DOI Preprint",
                "doi": "https://doi.org/10.1101/2024.02.10.579777",
                "publication_year": 2024,
                "type": "article",
                "authorships": [],
                "primary_location": {
                    "landing_page_url": "https://doi.org/10.1101/2024.02.10.579777",
                    "source": {"display_name": "Cold Spring Harbor Laboratory", "type": "repository"},
                },
            },
        ]
    }
    res = parse_openalex_works(sample)
    assert len(res) == 1
    candidate = res[0]
    assert isinstance(candidate, PaperCandidate)
    assert candidate.title == "Why Johnny Can't Write CSP"
    assert candidate.authors == ["Stefano Calzavara", "Alvise Rabitti"]
    assert candidate.year == 2017
    assert candidate.venue == "ACM CCS 2017"
    assert candidate.doi == "10.1145/3133956.3134000"
    assert candidate.url == "https://dl.acm.org/doi/10.1145/3133956.3134000"
    assert candidate.source == "openalex"


def test_detect_antibot_catches_captcha_and_403():
    assert detect_antibot_block(403, "Access denied") is not None
    assert detect_antibot_block(429, "Too many requests") is not None
    assert detect_antibot_block(200, "Please verify you are human - Cloudflare Turnstile") is not None
    assert detect_antibot_block(200, '<div class="g-recaptcha"></div>') is not None
    assert detect_antibot_block(200, '<div class="h-captcha"></div>') is not None
    assert detect_antibot_block(200, "<html><title>CSP Is Dead, Long Live CSP!</title></html>") is None
    assert detect_antibot_block(200, "<html><title>Analyzing hCaptcha Usability</title><body>hCaptcha study</body></html>") is None


def test_verify_doi_uses_stealth_fallback_on_403_and_reports_antibot_if_still_blocked():
    fake_fetcher = SimpleNamespace(
        get=lambda url, **kw: SimpleNamespace(status=403, text="Forbidden", url=url, css_first=lambda s: None)
    )
    stealth_calls = []

    def fake_stealth_fetch(url, **kw):
        stealth_calls.append((url, kw))
        return SimpleNamespace(status=200, text="cf-turnstile verify you are human", url=url, css_first=lambda s: None)

    fake_stealth = SimpleNamespace(fetch=fake_stealth_fetch)
    res = verify_doi_with_scrapling("10.1145/2976749.2978363", fetcher=fake_fetcher, stealth_fetcher=fake_stealth)
    assert isinstance(res, VerificationResult)
    assert res.status == "BLOCKED_ANTIBOT"
    assert len(stealth_calls) == 1
    assert stealth_calls[0][1].get("solve_cloudflare", False) is False


def test_verify_doi_returns_verified_with_scrapling_empty_text_response():
    html = "<html><head><title>CSP Is Dead, Long Live CSP!</title></head><body>Paper</body></html>"
    fake_resp = SimpleNamespace(
        status=200,
        text="",  # Scrapling 0.5.2 Response.text is '' on standard HTML
        html_content=html,
        body=html.encode("utf-8"),
        url="https://dl.acm.org/doi/10.1145/2976749.2978363",
        css=lambda q: SimpleNamespace(get=lambda: "CSP Is Dead, Long Live CSP!" if "title" in q else None),
    )
    fake_fetcher = SimpleNamespace(get=lambda url, **kw: fake_resp)
    fake_stealth = SimpleNamespace(fetch=lambda url, **kw: (_ for _ in ()).throw(AssertionError("Stealth should not run")))
    res = verify_doi_with_scrapling("https://doi.org/10.1145/2976749.2978363", fetcher=fake_fetcher, stealth_fetcher=fake_stealth)
    assert res.status == "VERIFIED"
    assert res.doi == "10.1145/2976749.2978363"
    assert res.http_status == 200
    assert res.resolved_url == "https://dl.acm.org/doi/10.1145/2976749.2978363"
    assert res.page_title == "CSP Is Dead, Long Live CSP!"


def test_verify_doi_recovers_via_stealth_fallback_without_captcha_bypass():
    fake_fetcher = SimpleNamespace(
        get=lambda url, **kw: SimpleNamespace(
            status=403, text="Forbidden", url="https://dl.acm.org/doi/10.1145/1", css_first=lambda s: None
        )
    )
    recorded_kw = {}

    def fake_stealth_fetch(url, **kw):
        recorded_kw.update(kw)
        return SimpleNamespace(
            status=200,
            text="",
            html_content="<html><head><title>Recovered Paper</title></head></html>",
            url=url,
        )

    fake_stealth = SimpleNamespace(fetch=fake_stealth_fetch)
    res = verify_doi_with_scrapling("10.1145/1", fetcher=fake_fetcher, stealth_fetcher=fake_stealth)
    assert res.status == "VERIFIED"
    assert res.page_title == "Recovered Paper"
    assert recorded_kw.get("headless") is True
    assert recorded_kw.get("disable_resources") is True
    assert not recorded_kw.get("solve_cloudflare", False)


def test_verify_doi_returns_not_found_and_network_error():
    fake_404 = SimpleNamespace(get=lambda url, **kw: SimpleNamespace(status=404, text="Not Found", url=url))
    fake_stealth = SimpleNamespace(fetch=lambda url, **kw: (_ for _ in ()).throw(AssertionError("Stealth should not run")))
    res_404 = verify_doi_with_scrapling("10.1145/missing", fetcher=fake_404, stealth_fetcher=fake_stealth)
    assert res_404.status == "NOT_FOUND"
    assert res_404.http_status == 404

    res_bad = verify_doi_with_scrapling("not-a-doi", fetcher=fake_404, stealth_fetcher=fake_stealth)
    assert res_bad.status == "NOT_FOUND"

    fake_err = SimpleNamespace(get=lambda url, **kw: (_ for _ in ()).throw(TimeoutError("request timed out")))
    res_err = verify_doi_with_scrapling("10.1145/timeout", fetcher=fake_err, stealth_fetcher=fake_stealth)
    assert res_err.status == "NETWORK_ERROR"
    assert "timed out" in res_err.note.lower()


def test_search_literature_with_scrapling_deduplicates_and_reports_blocked_domains():
    crossref_payload = {
        "message": {
            "items": [
                {
                    "title": ["CSP Is Dead, Long Live CSP!"],
                    "author": [{"given": "Lukas", "family": "Weichselbaum"}],
                    "DOI": "10.1145/2976749.2978363",
                    "URL": "https://doi.org/10.1145/2976749.2978363",
                    "container-title": ["CCS '16"],
                    "published": {"date-parts": [[2016]]},
                },
                {
                    "title": ["ArXiv Preprint Should Be Ignored"],
                    "DOI": "10.48550/arXiv.2401.00001",
                    "URL": "https://arxiv.org/abs/2401.00001",
                    "container-title": ["arXiv"],
                },
            ]
        }
    }
    openalex_payload = {
        "results": [
            {
                "id": "https://openalex.org/W1",
                "title": "CSP Is Dead, Long Live CSP!",
                "doi": "https://doi.org/10.1145/2976749.2978363",
                "publication_year": 2016,
                "type": "article",
                "authorships": [{"author": {"display_name": "Lukas Weichselbaum"}}],
                "primary_location": {
                    "landing_page_url": "https://dl.acm.org/doi/10.1145/2976749.2978363",
                    "source": {"display_name": "CCS '16", "type": "conference"},
                },
            },
            {
                "id": "https://openalex.org/W2",
                "title": "Another Peer Reviewed XSS Security Paper",
                "doi": "https://doi.org/10.1109/SP.2020.00001",
                "publication_year": 2020,
                "type": "article",
                "authorships": [{"author": {"display_name": "Alice Researcher"}}],
                "primary_location": {
                    "landing_page_url": "https://ieeexplore.ieee.org/document/9152630",
                    "source": {"display_name": "IEEE S&P", "type": "conference"},
                },
            },
        ]
    }

    def fake_get(url, **kw):
        if "api.crossref.org" in url:
            return SimpleNamespace(status=200, body=json.dumps(crossref_payload).encode("utf-8"), url=url)
        if "api.openalex.org" in url:
            return SimpleNamespace(status=200, body=json.dumps(openalex_payload).encode("utf-8"), url=url)
        if "10.1145/2976749.2978363" in url:
            return SimpleNamespace(
                status=403,
                text="Access denied",
                url="https://dl.acm.org/doi/10.1145/2976749.2978363",
            )
        if "10.1109/SP.2020.00001" in url:
            return SimpleNamespace(
                status=200,
                html_content="<html><head><title>Another Peer Reviewed Paper</title></head></html>",
                text="",
                url="https://ieeexplore.ieee.org/document/9152630",
            )
        return SimpleNamespace(status=404, text="Not found", url=url)

    fake_fetcher = SimpleNamespace(get=fake_get)
    fake_stealth = SimpleNamespace(
        fetch=lambda url, **kw: SimpleNamespace(
            status=200,
            text="Please verify you are human - cf-turnstile",
            url=url,
        )
    )

    result = search_literature_with_scrapling(
        queries=["content security policy", "CSP bypass"],
        max_per_query=5,
        fetcher=fake_fetcher,
        stealth_fetcher=fake_stealth,
    )

    assert len(result["candidates"]) == 2
    assert [c.doi for c in result["verified_candidates"]] == ["10.1109/SP.2020.00001"]
    assert "dl.acm.org" in result["blocked_domains"]
    assert any("BLOCKED_ANTIBOT" in issue for issue in result["issues"])
    assert result["verifications"]["10.1145/2976749.2978363"].status == "BLOCKED_ANTIBOT"
    assert result["verifications"]["10.1109/SP.2020.00001"].status == "VERIFIED"


def test_search_literature_does_not_false_positive_antibot_on_valid_api_json():
    crossref_payload = {
        "message": {
            "items": [
                {
                    "title": ["Bypassing cf-turnstile and g-recaptcha in Browser Web Security"],
                    "author": [{"given": "Alice", "family": "Researcher"}],
                    "DOI": "10.1145/9999999.1",
                    "URL": "https://doi.org/10.1145/9999999.1",
                    "container-title": ["USENIX Security"],
                }
            ]
        }
    }

    def fake_get(url, **kw):
        if "api.crossref.org" in url:
            return SimpleNamespace(status=200, body=json.dumps(crossref_payload).encode("utf-8"), url=url)
        if "api.openalex.org" in url:
            return SimpleNamespace(status=200, body=json.dumps({"results": []}).encode("utf-8"), url=url)
        return SimpleNamespace(
            status=200,
            html_content="<html><head><title>Paper Landing</title></head></html>",
            text="",
            url="https://www.usenix.org/paper",
        )

    res = search_literature_with_scrapling(
        queries=["captcha"],
        fetcher=SimpleNamespace(get=fake_get),
        stealth_fetcher=SimpleNamespace(fetch=lambda url, **kw: None),
    )
    assert len(res["verified_candidates"]) == 1
    assert res["blocked_domains"] == []


def test_verify_doi_returns_antibot_when_stealth_fallback_raises():
    fake_fetcher = SimpleNamespace(
        get=lambda url, **kw: SimpleNamespace(status=403, text="Forbidden", url="https://dl.acm.org/doi/10.1145/1")
    )
    fake_stealth = SimpleNamespace(
        fetch=lambda url, **kw: (_ for _ in ()).throw(RuntimeError("browser crashed"))
    )
    res = verify_doi_with_scrapling("10.1145/1", fetcher=fake_fetcher, stealth_fetcher=fake_stealth)
    assert res.status == "BLOCKED_ANTIBOT"
    assert "stealth fallback failed" in res.note.lower()


def test_verify_doi_triggers_stealth_fallback_on_200_js_challenge():
    fake_fetcher = SimpleNamespace(
        get=lambda url, **kw: SimpleNamespace(
            status=200,
            html_content="<html><head><title>Just a moment...</title></head><body>Checking</body></html>",
            text="",
            url="https://dl.acm.org/doi/10.1145/2",
        )
    )
    stealth_calls = []

    def fake_stealth_fetch(url, **kw):
        stealth_calls.append(url)
        return SimpleNamespace(
            status=200,
            html_content="<html><head><title>Actual Paper</title></head></html>",
            text="",
            url=url,
        )

    res = verify_doi_with_scrapling(
        "10.1145/2",
        fetcher=fake_fetcher,
        stealth_fetcher=SimpleNamespace(fetch=fake_stealth_fetch),
    )
    assert len(stealth_calls) == 1
    assert res.status == "VERIFIED"
    assert res.page_title == "Actual Paper"


def test_verify_doi_works_with_real_scrapling_response():
    real_resp = ScraplingResponse(
        "https://dl.acm.org/doi/10.1145/2976749.2978363",
        b"<html><head><title>CSP Is Dead &amp; Long Live CSP!</title></head><body>Full text</body></html>",
        200,
        "OK",
        {},
        {},
        {},
    )
    assert real_resp.text == ""
    res = verify_doi_with_scrapling(
        "10.1145/2976749.2978363",
        fetcher=SimpleNamespace(get=lambda url, **kw: real_resp),
        stealth_fetcher=SimpleNamespace(fetch=lambda url, **kw: (_ for _ in ()).throw(AssertionError("Stealth should not run"))),
    )
    assert res.status == "VERIFIED"
    assert res.page_title == "CSP Is Dead & Long Live CSP!"


def test_search_literature_rejects_verified_redirect_to_preprint_and_handles_api_429():
    crossref_payload = {
        "message": {
            "items": [
                {
                    "title": ["Sneaky XSS Preprint Redirect"],
                    "author": [{"given": "Ada", "family": "Lovelace"}],
                    "DOI": "10.1234/sneaky.1",
                    "URL": "https://example.org/redirect",
                    "container-title": ["Some Workshop"],
                }
            ]
        }
    }

    def fake_get(url, **kw):
        if "api.crossref.org" in url:
            return SimpleNamespace(status=200, body=json.dumps(crossref_payload).encode("utf-8"), url=url)
        if "api.openalex.org" in url:
            return SimpleNamespace(status=429, text="Too many requests", url=url)
        return SimpleNamespace(
            status=200,
            html_content="<html><head><title>arXiv Preprint</title></head></html>",
            text="",
            url="https://arxiv.org/abs/2401.99999",
        )

    res = search_literature_with_scrapling(
        queries=["csp"],
        fetcher=SimpleNamespace(get=fake_get),
        stealth_fetcher=SimpleNamespace(fetch=lambda url, **kw: None),
    )
    assert len(res["candidates"]) == 1
    assert res["verified_candidates"] == []
    assert "api.openalex.org" in res["blocked_domains"]
    assert any("arxiv.org" in issue or "preprint" in issue.lower() for issue in res["issues"])


def test_extract_markdown_references_parses_numbered_list(tmp_path):
    md = tmp_path / "report.md"
    md.write_text("# TÀI LIỆU THAM KHẢO\n\n1. **A. Author.** (2024). *\"Some Paper\"*. DOI: `10.1000/xyz`.\n", encoding="utf-8")
    refs = extract_markdown_references(str(md))
    assert len(refs) == 1
    assert refs[0]["doi"] == "10.1000/xyz"
    assert "Some Paper" in refs[0]["title"]


def test_extract_markdown_references_parses_all_formats_and_ignores_other_sections(tmp_path):
    md = tmp_path / "report.md"
    md.write_text(
        "## 7.3. Next Steps\n\n1. Do something unrelated.\n\n"
        "# TÀI LIỆU THAM KHẢO (REFERENCES)\n\n"
        "1. **H. Assal, S. Chiasson, et al.** (2025). *\"Software security in practice\"*. *Journal of Cybersecurity*. DOI: `10.1093/cybsec/tyaf005`.\n"
        "2. **L. Weichselbaum, M. Spagnuolo, S. Lekies, B. Raykwok.** (2016). *\"CSP Is Dead, Long Live CSP\"*. *CCS '16*, pp. 1376-1387.\n"
        "3. **World Wide Web Consortium (W3C).** (2024). *\"Content Security Policy Level 3\"*. W3C Working Draft. URL: `https://www.w3.org/TR/CSP3/`.\n\n"
        "***\n\n# PHỤ LỤC\n\n1. Appendix item.\n",
        encoding="utf-8",
    )
    refs = extract_markdown_references(str(md))
    assert [r["index"] for r in refs] == [1, 2, 3]
    assert refs[0]["doi"] == "10.1093/cybsec/tyaf005"
    assert refs[0]["year"] == 2025
    assert refs[0]["authors"] == ["H. Assal", "S. Chiasson"]
    assert refs[1]["doi"] == ""
    assert "B. Raykwok" in refs[1]["authors"]
    assert refs[2]["url"] == "https://www.w3.org/TR/CSP3/"


def test_audit_markdown_references_detects_missing_doi_and_author_mismatch(tmp_path):
    md = tmp_path / "report.md"
    md.write_text(
        "# TÀI LIỆU THAM KHẢO (REFERENCES)\n\n"
        "1. **L. Weichselbaum, M. Spagnuolo, S. Lekies, B. Raykwok.** (2016). *\"CSP Is Dead, Long Live CSP: On the Insecurity of Whitelists and the Future of Content Security Policy\"*. *CCS '16*.\n"
        "2. **Wrong Author.** (2025). *\"Real Paper Title\"*. *Journal X*. DOI: `10.1000/good`.\n"
        "3. **Jane Doe, John Smith.** (2024). *\"Verified Paper\"*. *Journal Y*. DOI: `10.1000/verified`.\n"
        "4. **World Wide Web Consortium (W3C).** (2024). *\"Content Security Policy Level 3\"*. URL: `https://www.w3.org/TR/CSP3/`.\n",
        encoding="utf-8",
    )

    crossref_search = {
        "message": {
            "items": [
                {
                    "title": ["CSP Is Dead, Long Live CSP: On the Insecurity of Whitelists and the Future of Content Security Policy"],
                    "author": [
                        {"given": "Lukas", "family": "Weichselbaum"},
                        {"given": "Michele", "family": "Spagnuolo"},
                        {"given": "Sebastian", "family": "Lekies"},
                        {"given": "Artur", "family": "Janc"},
                    ],
                    "DOI": "10.1145/2976749.2978363",
                    "URL": "https://doi.org/10.1145/2976749.2978363",
                    "container-title": ["Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security"],
                    "published": {"date-parts": [[2016]]},
                }
            ]
        }
    }
    crossref_works = {
        "10.1000/good": {
            "message": {
                "title": ["Real Paper Title"],
                "author": [{"given": "Alice", "family": "Researcher"}],
                "DOI": "10.1000/good",
                "URL": "https://doi.org/10.1000/good",
                "container-title": ["Journal X"],
                "published": {"date-parts": [[2025]]},
            }
        },
        "10.1000/verified": {
            "message": {
                "title": ["Verified Paper"],
                "author": [{"given": "Jane", "family": "Doe"}, {"given": "John", "family": "Smith"}],
                "DOI": "10.1000/verified",
                "URL": "https://doi.org/10.1000/verified",
                "container-title": ["Journal Y"],
                "published": {"date-parts": [[2024]]},
            }
        },
    }

    def fake_get(url, **kw):
        if "api.crossref.org/works?" in url:
            return SimpleNamespace(status=200, body=json.dumps(crossref_search).encode("utf-8"), url=url)
        for doi, payload in crossref_works.items():
            if f"api.crossref.org/works/{doi}" in url:
                return SimpleNamespace(status=200, body=json.dumps(payload).encode("utf-8"), url=url)
        if "doi.org/10.1145/2976749.2978363" in url:
            return SimpleNamespace(status=403, text="Forbidden", url="https://dl.acm.org/doi/10.1145/2976749.2978363")
        if "doi.org/10.1000/good" in url:
            return SimpleNamespace(status=200, html_content="<html><title>Real Paper Title</title></html>", text="", url="https://example.org/good")
        if "doi.org/10.1000/verified" in url:
            return SimpleNamespace(status=200, html_content="<html><title>Verified Paper</title></html>", text="", url="https://example.org/verified")
        if "w3.org/TR/CSP3" in url:
            return SimpleNamespace(status=200, html_content="<html><title>CSP Level 3</title></html>", text="", url=url)
        return SimpleNamespace(status=404, text="Not found", url=url)

    fake_stealth = SimpleNamespace(
        fetch=lambda url, **kw: SimpleNamespace(status=200, text="cf-turnstile verify you are human", url=url)
    )

    audited = audit_markdown_references(str(md), fetcher=SimpleNamespace(get=fake_get), stealth_fetcher=fake_stealth)
    assert len(audited) == 4

    ref1, ref2, ref3, ref4 = audited
    assert ref1["suggested_doi"] == "10.1145/2976749.2978363"
    assert any("MISSING_DOI" in issue for issue in ref1["issues"])
    assert any("AUTHOR_MISMATCH" in issue for issue in ref1["issues"])
    assert ref1["verification"]["status"] == "BLOCKED_ANTIBOT"

    assert any("AUTHOR_MISMATCH" in issue for issue in ref2["issues"])
    assert ref3["status"] == "VERIFIED"
    assert ref3["issues"] == []
    assert ref4["is_standard_doc"] is True
    assert ref4["issues"] == []


def test_main_cli_generates_json_and_markdown_reports(tmp_path, monkeypatch):
    md = tmp_path / "report.md"
    md.write_text(
        "# TÀI LIỆU THAM KHẢO\n\n"
        "1. **Jane Doe.** (2024). *\"Verified Paper\"*. *Journal Y*. DOI: `10.1000/verified`.\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "docs"

    crossref_search = {
        "message": {
            "items": [
                {
                    "title": ["Found XSS Security Paper"],
                    "author": [{"given": "Alice", "family": "Builder"}],
                    "DOI": "10.1109/SP.2024.1",
                    "URL": "https://doi.org/10.1109/SP.2024.1",
                    "container-title": ["IEEE S&P"],
                    "published": {"date-parts": [[2024]]},
                }
            ]
        }
    }
    crossref_work = {
        "message": {
            "title": ["Verified Paper"],
            "author": [{"given": "Jane", "family": "Doe"}],
            "DOI": "10.1000/verified",
            "URL": "https://doi.org/10.1000/verified",
            "container-title": ["Journal Y"],
            "published": {"date-parts": [[2024]]},
        }
    }

    def fake_get(url, **kw):
        if "api.crossref.org/works?" in url:
            return SimpleNamespace(status=200, body=json.dumps(crossref_search).encode("utf-8"), url=url)
        if "api.crossref.org/works/10.1000/verified" in url:
            return SimpleNamespace(status=200, body=json.dumps(crossref_work).encode("utf-8"), url=url)
        if "api.openalex.org" in url:
            return SimpleNamespace(status=200, body=json.dumps({"results": []}).encode("utf-8"), url=url)
        return SimpleNamespace(status=200, html_content="<html><title>Paper</title></html>", text="", url="https://ieeexplore.ieee.org/paper")

    monkeypatch.setattr("scripts.scrapling_lit_search.Fetcher", SimpleNamespace(get=fake_get))
    monkeypatch.setattr("scripts.scrapling_lit_search.StealthyFetcher", SimpleNamespace(fetch=lambda url, **kw: None))

    exit_code = main(
        [
            "--audit-report",
            str(md),
            "--queries",
            "Content Security Policy",
            "--out-dir",
            str(out_dir),
        ]
    )
    assert exit_code == 0

    json_path = out_dir / "verified_references_report.json"
    md_path = out_dir / "verified_references_report.md"
    assert json_path.exists()
    assert md_path.exists()

    report_data = json.loads(json_path.read_text(encoding="utf-8"))
    assert len(report_data["verified_papers"]) == 1
    assert len(report_data["audited_references"]) == 1
    md_text = md_path.read_text(encoding="utf-8")
    assert "Found XSS Security Paper" in md_text
    assert "Verified Paper" in md_text


def test_verify_doi_handles_binary_pdf_scrapling_response_without_unicode_error():
    pdf_resp = ScraplingResponse(
        "https://www.ndss-symposium.org/wp-content/uploads/2020/02/23046.pdf",
        b"%PDF-1.5\n%\xd0\xd1\xd2\xd3\n1 0 obj\n<<>>\nendobj\n",
        200,
        "OK",
        {"content-type": "application/pdf"},
        {},
        {},
    )
    res = verify_doi_with_scrapling(
        "10.14722/ndss.2020.23046",
        fetcher=SimpleNamespace(get=lambda url, **kw: pdf_resp),
        stealth_fetcher=SimpleNamespace(fetch=lambda url, **kw: (_ for _ in ()).throw(AssertionError("Stealth should not run"))),
    )
    assert res.status == "VERIFIED"
    assert res.http_status == 200
    assert res.resolved_url.endswith("23046.pdf")


def test_audit_markdown_references_rejects_unrelated_crossref_match_and_prefers_author_match(tmp_path):
    md = tmp_path / "report.md"
    md.write_text(
        "# TÀI LIỆU THAM KHẢO\n\n"
        "1. **Mario Heiderich, Christopher Späth, Jörg Schwenk.** (2017). *\"DOMPurify: Client-Side HTML Sanitization for Modern Web Applications\"*. Cure53 Whitepaper.\n"
        "2. **J. H. Saltzer and M. D. Schroeder.** (1975). *\"The protection of information in computer systems\"*. *Proceedings of the IEEE*, Vol. 63, No. 9.\n",
        encoding="utf-8",
    )

    unrelated_payload = {
        "message": {
            "items": [
                {
                    "title": ["Automated Client-Side Monitoring for Web Applications"],
                    "author": [{"given": "Shauvik Roy", "family": "Choudhary"}],
                    "DOI": "10.1109/icstw.2009.44",
                    "URL": "https://doi.org/10.1109/icstw.2009.44",
                    "container-title": ["ICSTW 2009"],
                    "published": {"date-parts": [[2009]]},
                }
            ]
        }
    }
    saltzer_payload = {
        "message": {
            "items": [
                {
                    "title": ["Protection of information in computer systems"],
                    "author": [{"given": "Jerome H.", "family": "Saltier"}, {"given": "Michael P.", "family": "Schroeder"}],
                    "DOI": "10.1109/csit.1975.6498831",
                    "URL": "https://doi.org/10.1109/csit.1975.6498831",
                    "container-title": ["IEEE CSIT Newsletter"],
                    "published": {"date-parts": [[1975]]},
                },
                {
                    "title": ["The protection of information in computer systems"],
                    "author": [{"given": "J.H.", "family": "Saltzer"}, {"given": "M.D.", "family": "Schroeder"}],
                    "DOI": "10.1109/proc.1975.9939",
                    "URL": "https://doi.org/10.1109/proc.1975.9939",
                    "container-title": ["Proceedings of the IEEE"],
                    "published": {"date-parts": [[1975]]},
                },
            ]
        }
    }

    def fake_get(url, **kw):
        if "DOMPurify" in url:
            return SimpleNamespace(status=200, body=json.dumps(unrelated_payload).encode("utf-8"), url=url)
        if "protection+of+information" in url:
            return SimpleNamespace(status=200, body=json.dumps(saltzer_payload).encode("utf-8"), url=url)
        return SimpleNamespace(status=200, html_content="<html><title>Paper</title></html>", text="", url=url)

    audited = audit_markdown_references(
        str(md),
        fetcher=SimpleNamespace(get=fake_get),
        stealth_fetcher=SimpleNamespace(fetch=lambda url, **kw: None),
    )
    assert len(audited) == 2
    ref1, ref2 = audited
    assert ref1["suggested_doi"] == ""
    assert any("CROSSREF_NO_MATCH" in issue for issue in ref1["issues"])
    assert not any("AUTHOR_MISMATCH" in issue for issue in ref1["issues"])

    assert ref2["suggested_doi"] == "10.1109/proc.1975.9939"
    assert not any("AUTHOR_MISMATCH" in issue for issue in ref2["issues"])


def test_verify_doi_treats_http_202_empty_title_as_interstitial_and_triggers_stealth_fallback():
    fake_202 = SimpleNamespace(
        get=lambda url, **kw: SimpleNamespace(
            status=202,
            html_content="<html><body><script>challenge()</script></body></html>",
            text="",
            url="https://ieeexplore.ieee.org/document/7839808/",
        )
    )
    stealth_calls = []

    def unresolved_stealth(url, **kw):
        stealth_calls.append(url)
        return SimpleNamespace(status=202, html_content="<html><body></body></html>", text="", url=url)

    res_blocked = verify_doi_with_scrapling(
        "10.1109/secdev.2016.039",
        fetcher=fake_202,
        stealth_fetcher=SimpleNamespace(fetch=unresolved_stealth),
    )
    assert len(stealth_calls) == 1
    assert res_blocked.status == "BLOCKED_ANTIBOT"
    assert "202" in res_blocked.note

    res_recovered = verify_doi_with_scrapling(
        "10.1109/secdev.2016.039",
        fetcher=fake_202,
        stealth_fetcher=SimpleNamespace(
            fetch=lambda url, **kw: SimpleNamespace(
                status=200,
                html_content="<html><head><title>Adopting Strict CSP</title></head></html>",
                text="",
                url=url,
            )
        ),
    )
    assert res_recovered.status == "VERIFIED"
    assert res_recovered.page_title == "Adopting Strict CSP"


def test_audit_markdown_references_does_not_mark_verified_when_crossref_fails(tmp_path):
    md = tmp_path / "report.md"
    md.write_text(
        "# TÀI LIỆU THAM KHẢO\n\n"
        "1. **A. Author.** (2024). *\"Paper A\"*. *Conf*. DOI: `10.1000/neterr`.\n"
        "2. **B. Author.** (2024). *\"Paper B\"*. *Conf*. DOI: `10.1000/cr404`.\n"
        "3. **C. Author.** (2024). *\"Paper C\"*. *Conf*. DOI: `10.1000/cr429`.\n",
        encoding="utf-8",
    )

    def fake_get(url, **kw):
        if "api.crossref.org/works/10.1000/neterr" in url:
            raise TimeoutError("crossref timed out")
        if "api.crossref.org/works/10.1000/cr404" in url:
            return SimpleNamespace(status=404, text="Not Found", url=url)
        if "api.crossref.org/works/10.1000/cr429" in url:
            return SimpleNamespace(status=429, text="Too many requests", url=url)
        return SimpleNamespace(
            status=200,
            html_content="<html><head><title>Live Paper</title></head></html>",
            text="",
            url="https://example.org/paper",
        )

    audited = audit_markdown_references(
        str(md),
        fetcher=SimpleNamespace(get=fake_get),
        stealth_fetcher=SimpleNamespace(fetch=lambda url, **kw: None),
    )
    assert len(audited) == 3
    assert audited[0]["verification"]["status"] == "VERIFIED"
    assert audited[0]["status"] == "ISSUE_FOUND"
    assert any("NETWORK_ERROR" in issue for issue in audited[0]["issues"])

    assert audited[1]["verification"]["status"] == "VERIFIED"
    assert audited[1]["status"] == "ISSUE_FOUND"
    assert any("NOT_FOUND" in issue for issue in audited[1]["issues"])

    assert audited[2]["verification"]["status"] == "VERIFIED"
    assert audited[2]["status"] == "BLOCKED_ANTIBOT"
    assert any("BLOCKED_ANTIBOT" in issue for issue in audited[2]["issues"])


def test_request_delay_sleeps_between_consecutive_network_calls(monkeypatch):
    sleeps = []
    monkeypatch.setattr("scripts.scrapling_lit_search.time.sleep", lambda s: sleeps.append(s))

    crossref_payload = {
        "message": {
            "items": [
                {
                    "title": ["CSP Is Dead, Long Live CSP!"],
                    "author": [{"given": "Lukas", "family": "Weichselbaum"}],
                    "DOI": "10.1145/2976749.2978363",
                    "URL": "https://doi.org/10.1145/2976749.2978363",
                    "container-title": ["CCS '16"],
                    "published": {"date-parts": [[2016]]},
                }
            ]
        }
    }

    def fake_get(url, **kw):
        if "api.crossref.org" in url:
            return SimpleNamespace(status=200, body=json.dumps(crossref_payload).encode("utf-8"), url=url)
        if "api.openalex.org" in url:
            return SimpleNamespace(status=200, body=json.dumps({"results": []}).encode("utf-8"), url=url)
        return SimpleNamespace(status=403, text="Forbidden", url="https://dl.acm.org/doi/10.1145/2976749.2978363")

    fake_stealth = SimpleNamespace(
        fetch=lambda url, **kw: SimpleNamespace(status=200, html_content="<html><title>Paper</title></html>", text="", url=url)
    )

    search_literature_with_scrapling(
        queries=["CSP"],
        fetcher=SimpleNamespace(get=fake_get),
        stealth_fetcher=fake_stealth,
        request_delay=0.25,
    )
    # 2 API calls + 1 DOI Fetcher call + 1 Stealth fallback call = 4 calls -> 3 delays between calls
    assert len(sleeps) >= 3
    assert all(s == 0.25 for s in sleeps)

    sleeps.clear()
    verify_doi_with_scrapling(
        "10.1145/2976749.2978363",
        fetcher=SimpleNamespace(get=fake_get),
        stealth_fetcher=fake_stealth,
        request_delay=0.1,
    )
    assert sleeps == [0.1]


def test_search_literature_filters_off_topic_authorless_and_thesis_candidates():
    crossref_payload = {
        "message": {
            "items": [
                {
                    "title": ["XSS"],
                    "DOI": "10.1007/978-1-4419-5906-5_1226",
                    "URL": "https://doi.org/10.1007/978-1-4419-5906-5_1226",
                    "container-title": ["Encyclopedia of Cryptography and Security"],
                },
                {
                    "title": ["Availability of Hand Sanitization in a District General Hospital"],
                    "DOI": "10.1302/3114-210048",
                    "URL": "https://doi.org/10.1302/3114-210048",
                    "container-title": ["OrthoMedia"],
                },
                {
                    "title": ["Hand Sanitization"],
                    "author": [{"given": "Sai Krishna", "family": "Mouli"}],
                    "DOI": "10.21275/sr22418102917",
                    "URL": "https://doi.org/10.21275/sr22418102917",
                    "container-title": ["International Journal of Science and Research (IJSR)"],
                },
                {
                    "title": ["AI Agents"],
                    "author": [{"given": "Aabhas", "family": "Nograiya"}],
                    "DOI": "10.63844/ijaitr.v3.i1.2026.258-261",
                    "URL": "https://doi.org/10.63844/ijaitr.v3.i1.2026.258-261",
                    "container-title": ["International Journal of Advancement and Innovation"],
                },
                {
                    "title": ["Juice Sample from Street Side Shop"],
                    "author": [{"given": "Misbah", "family": "Sultana"}],
                    "DOI": "10.21275/sr23718234025",
                    "URL": "https://doi.org/10.21275/sr23718234025",
                    "container-title": ["International Journal of Science and Research (IJSR)"],
                },
                {
                    "title": ["XSnare : application-specific, cross-site scripting protection"],
                    "author": [{"given": "Jose Carlos", "family": "Pazos"}],
                    "DOI": "10.14288/1.0384040",
                    "URL": "https://doi.library.ubc.ca/10.14288/1.0384040",
                    "container-title": ["cIRcle (University of British Columbia)"],
                },
                {
                    "title": ["Complex Security Policy? A Longitudinal Analysis of Deployed Content Security Policies"],
                    "author": [{"given": "Sebastian", "family": "Roth"}],
                    "DOI": "10.14722/ndss.2020.23046",
                    "URL": "https://doi.org/10.14722/ndss.2020.23046",
                    "container-title": ["NDSS"],
                },
            ]
        }
    }

    def fake_get(url, **kw):
        if "api.crossref.org" in url:
            return SimpleNamespace(status=200, body=json.dumps(crossref_payload).encode("utf-8"), url=url)
        if "api.openalex.org" in url:
            return SimpleNamespace(status=200, body=json.dumps({"results": []}).encode("utf-8"), url=url)
        return SimpleNamespace(status=200, html_content="<html><title>Paper</title></html>", text="", url="https://www.ndss-symposium.org/paper.pdf")

    res = search_literature_with_scrapling(
        queries=["XSS CSP"],
        fetcher=SimpleNamespace(get=fake_get),
        stealth_fetcher=SimpleNamespace(fetch=lambda url, **kw: None),
    )
    assert [c.doi for c in res["verified_candidates"]] == ["10.14722/ndss.2020.23046"]
    assert res["filtered_off_topic"] == 6


def test_audit_does_not_classify_academic_paper_mentioning_owasp_in_title_as_standard_doc(tmp_path):
    md = tmp_path / "report.md"
    md.write_text(
        "# TÀI LIỆU THAM KHẢO\n\n"
        "1. **Jane Doe.** (2024). *\"Evaluating Web Scanners Against (OWASP) Benchmarks\"*. *Journal of Security*.\n",
        encoding="utf-8",
    )

    def fake_get(url, **kw):
        return SimpleNamespace(status=200, body=json.dumps({"message": {"items": []}}).encode("utf-8"), url=url)

    audited = audit_markdown_references(
        str(md),
        fetcher=SimpleNamespace(get=fake_get),
        stealth_fetcher=SimpleNamespace(fetch=lambda url, **kw: None),
    )
    assert len(audited) == 1
    assert audited[0]["is_standard_doc"] is False
    assert audited[0]["status"] == "ISSUE_FOUND"
    assert "MISSING_DOI" in audited[0]["issues"]


def test_preprint_osf_word_boundary_and_doi_prefix_plus_response_edge_cases():
    # Non-OSF venue containing "osf" substring must NOT be rejected; OSF venue & 10.17605/osf.io/ DOI must be rejected
    assert is_peer_reviewed_candidate(
        "https://example.org/paper", "10.1000/josf.1", "Journal of Open Source Frameworks (JOSF)"
    ) is True
    assert is_peer_reviewed_candidate(
        "https://example.org/paper", "10.1000/osf.1", "OSF Preprints"
    ) is False
    assert is_peer_reviewed_candidate(
        "https://doi.org/10.17605/osf.io/abcde", "10.17605/osf.io/abcde", "Some Journal"
    ) is False

    # status=None must not raise TypeError, <title lang="en">Just a moment...</title> detected, empty .text node handled
    fake_none_status = SimpleNamespace(
        status=None,
        html_content='<html><head><title lang="en">Just a moment...</title></head></html>',
        text="",
        url="https://example.org/challenge",
        css_first=lambda sel: SimpleNamespace(text=""),
    )
    stealth_resp = SimpleNamespace(
        status=200,
        html_content="<html><head><title>Actual Paper</title></head></html>",
        text="",
        url="https://example.org/paper",
        css_first=lambda sel: SimpleNamespace(text="Actual Paper"),
    )
    res = verify_doi_with_scrapling(
        "10.1000/none-status",
        fetcher=SimpleNamespace(get=lambda url, **kw: fake_none_status),
        stealth_fetcher=SimpleNamespace(fetch=lambda url, **kw: stealth_resp),
    )
    assert res.status == "VERIFIED"
    assert res.page_title == "Actual Paper"
