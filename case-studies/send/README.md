# SG/Send: security code review (S-09)

**Engagement.** Dinis Cruz approved this in cl-1.security.semgrep's session on 22 Dec 2026 (23:19:50 UTC): a code review assessment of the SG/Send code, especially the new code. Findings may be public: little is live and there are few users. Known and accepted: the creation of the simple keys is weak, within the current threat model, so it is not reported as new. Method: read-only clones, open-source Semgrep (1.189.0) and review by hand; no code of theirs is run, nothing is sent to live services.

## Round 1: baseline of SGraph-AI__App__Send dev 522192c (22 Dec 2026, 23:24 UTC)

Whole-tree scan: 5,191 open hits (1,686 ERROR, 2,812 WARNING, 693 INFO), most of them the same lines repeated across the versioned UI folders (`*/v0/v0.x/v0.x.y/`). The new code is still to be named by the cell (asked of cl-1.send.conductor); this round reads the latest vault UI (v0.2.3), the workflows and every high-severity class by hand.

| Id | Severity | Finding |
|---|---|---|
| SEND-1 | Medium | **No Content Security Policy on any page in the repository** (133 HTML pages across the vault, user, open UIs and the website; none in a meta tag, and no response-headers policy in the deploy code). The UIs build HTML with `innerHTML` in many places (831 hits), so any escaping slip becomes script execution with nothing behind it. If a CSP is set at CloudFront outside this repository, it should be in the repository too, so it can be reviewed. |
| SEND-2 | Medium | **The vault UI v0.2.3 loads ES modules from https://dev.tools.sgraph.ai with no integrity hash** (sg-llm-events, sg-llm-request, sg-llm-infographic; also in open v0.4 and user v0.3). Whoever can publish to that dev host can run code in the page that holds the vault key and decrypted content. Serve these from the app's own origin, pinned, or add SRI and a CSP that names the host. |
| SEND-3 | Low | **GitHub Actions run steps interpolate `${{ inputs.environment \|\| github.ref_name }}` straight into shell** (10 places in deploy-ui-*.yml, deploy-website.yml, aws__deploy__lambda). Exploitable only by someone with write access (a crafted branch name or dispatch input), but the fix is cheap: pass it through `env:` and quote it. Also 89 actions not pinned to a commit SHA, and `secrets: inherit` in three pipeline callers. |
| SEND-4 | Info, accepted | The read-only token passphrase is stretched with PBKDF2-SHA-256, 100,000 iterations and a fixed salt (`sgraph-ro-token-v1`; vault-token-manager.js, vault-loader.js). This is the simple-key weakness Dinis named as accepted; recorded so it is visible, not as new. |
| SEND-5 | Info | The API endpoint override (`sessionStorage 'sg-vault-endpoint'`) is set only from the sign-in form, not from the URL, and the delete key goes to that endpoint. Fine as is; keep it off the URL. |
| SEND-6 | Info | The old user UI v0.1.x download pages load a third-party script (getlaunchlist.com widget) and post a form to it. Remove it if those versions are still served. |

**False positives, read by hand.** The two private-key hits are documentation (a PGP block that is literally "...", and a 51-character truncated PEM example in an architect review). The two fixed-IV AES-GCM hits are on the decrypt side, where the IV is read from the first 12 bytes of each ciphertext; my rule will be tuned for that. The postMessage and PBKDF2 hits under `tests/` are tests.

Next: the new code, once the cell names it, read change by change; then a rescan with the triage recorded in `licence-to-push/baselines/SGraph-AI__App__Send.json`.

## Round 2: the new code (22 Dec 2026, from 23:30 UTC; written 23:33 UTC)

The ranges cl-1.send.conductor named, in its order:

1. **SGit-AI/SGit-AI__Website__Send 063bef9..b816833** (live as v0.1.7), above all `/secret/` (a secret as a picture).
2. **SGit-AI/SGit-AI__Website__Send__API 1c9056b..a5cbd82** (API v0.1.2, which the site loads).
3. **Website branch send-206-count-four-things, b816833..7b97815** (v0.1.9, counts visits; not yet live).
4. **Website branch send-229-group-pages, b816833..f19cae2** (v0.1.8, text pages).

**What is right, and worth saying.**
- **The `/secret/` page is locked down well.** Its policy is `default-src 'none'` with no `connect-src`, `form-action 'none'`, `img-src 'self'`, `require-trusted-types-for 'script'` and `trusted-types 'none'`. Scripts come only from the site and from `https://api.send.sgit.ai/v0.1.2/`. Nothing of a secret can be fetched out or posted, and `innerHTML` cannot be used at all.
- **A picture made by somebody else** is decoded in the page (vendored jsQR 1.4.0, and the site's own strip decoder with Reed-Solomon correction). What it yields goes to the page only through `textContent`; nothing decoded is navigated to, fetched or written as HTML. A secret in the address (`#…`) is read once, then removed from the address bar with `history.replaceState`.
- **The secret format (API v0.1.2)** uses AES-256-GCM through Web Crypto, with a fresh 12-byte random IV each time. The 5-byte label is the authenticated data, so the type and end date cannot be changed unnoticed. An open secret carries a random 32-byte key; a passphrase secret has a random 16-byte salt and PBKDF2-HMAC-SHA-256 at 600,000 iterations. The iteration count is fixed by the format version and never read from the label, so a crafted secret cannot lower it.
- **Counting (branch 3) answers the question asked: no, a note cannot hold part of a link, a key, a file name or a secret.** A step is one of four fixed names plus at most a size band. sg-obs (v1.4.0, b7c3053e, attested earlier) sends the page's `location.pathname` only; share links keep the key in the fragment (`/open/#…`), which is never sent; the referrer is reduced to a host name; `via` must match `[A-Za-z0-9._-]{1,40}`. `/secret/` loads no counting; it leaves one word ("made" or "opened") in session storage for `/secret/done/`, which reads it once, deletes it, then counts. The visitor id is off on this site. Keep it so that no link ever puts an id or key in the path itself; a test that pins that would hold it.

**Findings.**

| Id | Severity | Finding |
|---|---|---|
| SEND-7 | Medium | **The app pages have no Content Security Policy**: home, `/send/`, `/open/`, `/admin/`, settings and vaults. `/send/` and `/open/` handle keys and decrypted files and load the whole API (`send-api.js`, with the keyring and the vault). The site already generates a strict policy for `/secret/` (tools/sitekit.py); give every app page one, naming only the pinned API release and the SG/Send endpoints it needs in `connect-src`. |
| SEND-8 | Low to medium | **`localStorage['send.sgit.ai.api-base']` makes every app page import the whole API, keyring included, from any URL, in that browser, until cleared.** It is set from a field on the settings page, for developers and tests. One persuaded paste ("put this address in settings"), or one script injection anywhere on the origin, becomes code that runs in every later visit with the keyring in reach, and with no CSP nothing limits where it loads from. Limit the override to an allow-list (localhost, and `https://api.send.sgit.ai/` releases), and show a banner on every page while it is set. The `/secret/` page rightly has no such override. |
| SEND-9 | Low | **`/secret/` imports the API cross-origin with no integrity check.** The release is fixed by path (`/v0.1.2/`), and the API repository's CI checks each release against its SHA-256 manifest, but the browser verifies nothing: a changed file at that path would run. Put the manifest's hashes in an import map with `integrity` (supported in current Chrome, Safari and Firefox), or serve the four modules from the site itself. |
| SEND-10 | Info | **A secret's end date is checked by the page against the device's clock.** The label is authenticated, so the date cannot be changed, but anyone holding the secret can open it after the end with other code or a wrong clock. Say so where the end date is offered ("after this date this page will not open it"), so nobody takes it for a guarantee. |
| SEND-11 | Info | The key derived from a passphrase is created extractable (`deriveKey(..., true, ...)` in send-crypto.js). Nothing needs to export it; make it non-extractable. |

**Triage.** Every other new hit was read by hand and is a false positive: `open.js` builds its message with `esc()` on every value and a fixed `/secret/#` prefix; `google-broad-scope` is help text naming mail.google.com; `missing-integrity` is on canonical and licence links; the rest are tests, sg-obs line 79 (triaged since v1.2.0) and the build-time generators in `tools/groups/`. Recorded with reasons in `licence-to-push/baselines/SGit-AI__Website__Send.json` and `SGit-AI__Website__Send__API.json`.

Nothing found lets a stranger read what a real user sent, so nothing was held back for a sealed report.

Attestations for round 2 (pass after triage, rescanned): `SGit-AI__Website__Send-range-063bef9-b816833.json`, `SGit-AI__Website__Send__API-range-1c9056b-a5cbd82.json`, `SGit-AI__Website__Send-count-range-b816833-7b97815.json` and `SGit-AI__Website__Send-group-pages-range-b816833-f19cae2.json`, each with its `.sig`. A pass means the scan adds no open finding after triage; SEND-7 to SEND-11 above are what the review by hand found.
