# Verified Academic Literature & Technical Standards Audit (5-Paper Curated SOTA Core)

## 1. 5-Paper Curated SOTA Core (Peer-Reviewed Q1 / Top-Tier Conferences)

All five core papers below are peer-reviewed, zero preprints (`arXiv` excluded), and have been directly verified via live Open Access browser views, full downloaded PDFs, or Crossref/publisher verification:

1. **Weichselbaum, L., Spagnuolo, M., Lekies, S., & Janc, A. (2016).** *"CSP Is Dead, Long Live CSP! On the Insecurity of Whitelists and the Future of Content Security Policy."* *Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security (CCS '16)*, pp. 1376–1387. DOI: `10.1145/2976749.2978363` ([Open Access ACM DL](https://dl.acm.org/doi/10.1145/2976749.2978363), verified in Chrome session; 4th author verified via ACM DL & CrossRef as Artur Janc).
   - **Verified Findings:** Analysis of 1,680,867 hosts and 26,011 distinct CSPs shows **94.72%** of XSS policies are bypassable, **14/15** commonly whitelisted domains contain unsafe JSONP/gadget endpoints, **75.81%** rely on insecure whitelists, leaving **99.34%** of hosts unprotected; proposes `'strict-dynamic'` + cryptographic nonces and dual allowlist+nonce pairing against gadgets.

2. **Sabino, N., Cassel, D., Abreu, R., Adao, P., Jia, L., & Santos, N. (2026).** *"DOM-XSS Detection via Webpage Interaction Fuzzing and URL Component Synthesis."* *Network and Distributed System Security Symposium (NDSS 2026)*. DOI: `10.14722/ndss.2026.231467` ([Full 20-Page PDF](docs/papers_cache/sabino_ndss2026.pdf), verified & cropped).
   - **Verified Findings:** Evaluates SWIPE across 44,480 URLs (Tranco top 30k); proves black-box scanners like OWASP ZAP detect only **2/194 (1.03%)** vulnerable DOM-XSS pages compared to Chromium interaction fuzzing + taint analysis (Table IV), reports **13.3%** Chromium Trusted Types adoption (2025), and demonstrates Trusted Types protection depends directly on policy rigor rather than header presence alone (Sec. V).

3. **Roth, S., Grober, L., Baus, P., Krombholz, K., & Stock, B. (2024).** *"Trust Me If You Can - How Usable Is Trusted Types In Practice?"* *Proceedings of the 33rd USENIX Security Symposium (USENIX Security '24)*, pp. 6003–6020, ISBN `978-1-939133-44-1` ([Official USENIX Presentation](https://www.usenix.org/conference/usenixsecurity24/presentation/roth), [Full 19-Page PDF](docs/papers_cache/roth_usenix2024.pdf)).
   - **Verified Findings:** Controlled qualitative and coding usability study with **N = 13** real-world Web developers (mean **SUS = 58.75**). Only **7/13** built secure `createHTML` policies (all using DOMPurify); custom sanitizers were trivially bypassable. Exposes sourceless same-origin iframe inheritance bugs, shows `startsWith`/RegEx `createScriptURL` checks are bypassable via JSONP/Open Redirects, and formalizes transitional `default` policy -> scoped named policy hardening alongside native Web Sanitizer APIs.

4. **Kaleli, B., Egele, M., & Stringhini, G. (2024).** *"EasyCSPeasy: A Server-Side and Language-Agnostic XSS Mitigation by Devising and Ensuring Compliance with CSP."* *Security and Privacy in Communication Networks (SecureComm 2024)*, Springer LNICST Vol. 629, pp. 320–346. DOI: `10.1007/978-3-031-94455-0_15` ([Springer Chapter](https://link.springer.com/chapter/10.1007/978-3-031-94455-0_15), [27-Page Open Access PDF](docs/papers_cache/easycspeasy_securecomm2024.pdf)).
   - **Verified Findings:** Replaces brittle manual CSP writing with a standalone two-phase server pipeline (Learning + Rewriting) generating a **Dual Safe CSP** (`C1` allowlist/hashes + `C2` nonce/`'strict-dynamic'`) that defeats Type 1 script gadgets and Open Redirects, while automatically rewriting inline event handlers (`<button onclick=...>`) into non-inline nonce-backed `addEventListener` calls (`51/51` app flows passing across 6 apps, **53 ms** median overhead, blocking Reflected/Stored/DOM-XSS).

5. **Park, S., Kim, J., Keum, S., Lee, H., & Son, S. (2025).** *"TrustyMon: Practical Detection of DOM-based Cross-Site Scripting Attacks Using Trusted Types."* *Proceedings of the 20th ACM Asia Conference on Computer and Communications Security (ASIA CCS '25)*, pp. 1323–1337. DOI: `10.1145/3708821.3733889` ([Open Access ACM DL HTML/PDF](https://dl.acm.org/doi/10.1145/3708821.3733889), source repo `WSP-LAB/TrustyMon`).
   - **Verified Findings:** Two-phase framework (**Extraction Phase -> Monitoring Phase**) leveraging browser-native W3C Trusted Types without browser patches. Extracts AST-normalized script signatures (preserving built-in identifiers) and query-stripped ScriptURL SHA-256 hashes (**546 signatures** across 16 apps, **99%** collected within 12 minutes). Detects **19/19 (100%)** real DOM-XSS CVEs and **75/75** attack payloads (**0/37** HideNoSeek isomorphic bypasses), adding only **27.02 ms (5.68%)** page-load overhead, and catching **2,181/2,181** attacks across 727 Tranco Top 1,000 sites.

*(Supporting longitudinal context: Roth et al., NDSS 2020, DOI `10.14722/ndss.2020.23046` — 56% CSP-RO abandonment & <5% Strict CSP adoption.)*

## 2. Technical Standards, Libraries & Runtime Artifacts

- **W3C Content Security Policy Level 3** — `https://www.w3.org/TR/CSP3/` & Google `web.dev/articles/strict-csp`
- **W3C Trusted Types Specification** — `https://w3c.github.io/trusted-types/dist/spec/`
- **W3C HTML Sanitizer API (`Element.setHTML` / `Sanitizer`)** — `https://wicg.github.io/sanitizer-api/` (shipped natively in Chrome 146+ / Firefox 148+; verified live in Chrome 158)
- **Cure53 DOMPurify 3.5.1 (Apache-2.0 / MPL-2.0)** — `https://github.com/cure53/DOMPurify` (patching `CVE-2025-15599` & mXSS edge cases; SHA-256 `a13be6d8a4a810f42894a3112b219d642e403146100afee22d923a0ae9476d64`)
- **OWASP Juice Shop & OWASP ASVS v4.0.3** — `https://owasp.org/www-project-juice-shop/`
- **Google RAIL Performance Model** — `https://web.dev/rail/` (100 ms interactive budget)
- **Live Browser Harness Reality:** Local HTTP server + real Selenium/Chrome 158 3-seed evaluation (`42, 100, 2026`) across Datasets A, B, and C comparing `D0–D5`, `D6_Compat`, `D6_Strict`, and SOTA unified **`D6_SOTA`** (zero `'unsafe-eval'`, zero test-fixture string hardcoding).
