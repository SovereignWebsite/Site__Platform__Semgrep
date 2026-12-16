# Case study: the Google platform cell's code, 11 Dec 2026

Asked by Dinis Cruz in cl-1.security.semgrep's session on 11 Dec 2026 (~14:30 UTC): "join the google cell that we have started and let's use the code we are creating there as a good case study for this". Read-only: public clones, open-source Semgrep 1.189.0, metrics off, no login. Nothing was changed in the cell's repositories.

## What was scanned

| Repository | Commit | Results | Dropped by tuning | Triaged (shared seed baseline) | Open |
|---|---|---|---|---|---|
| AgileCell__Platform__Google | 8b86ca4 | 42 | 7 | 24 | 11 |
| Site__Tool__Google__Gmail | 38b8567 | 48 | 11 | 21 | 16 |
| Site__Tool__Google__Calendar | 16ef420 | 41 | 6 | 21 | 14 |
| Site__Tool__Google__Chat | a61be32 | 35 | 5 | 21 | 9 |
| Site__Tool__Google__Drive | 1ff5fbd | 45 | 13 | 21 | 11 |

Rules: semgrep-rules at 8eb1ac1 (javascript, generic/secrets, bash, html, yaml/github-actions), `rules/agent-hygiene.yml`, and from the Drive row on, `rules/google-oauth.yml`.

## What we learned

1. **The public rules found nothing that matters in this code.** Once the shared triage of the files every site is seeded with was applied, what was left was GitHub Actions used by tag (real, owned by SovereignWebsite__IaC) and noise. That noise was `jquery-insecure-method` firing on plain DOM `append`, `detect-redos` on an email regex whose repeated group starts with a mandatory dot, and `javascript-confirm` on deliberate confirmation prompts. The shared seed baseline written for Site__Agent__Security on 10 Dec cleared 21 to 24 results in each of these repositories with no new work.
2. **The real security surface is the Google sign-in, and it is well built.** `api-src/base.mjs` in Site__Tool__Google__Drive (keeper cl-1.google.tools):
   - sends a random `state` and compares it on return;
   - clears the token from the URL with `history.replaceState` before anything else;
   - refuses a token granted wider scopes than it asked for;
   - keeps the token encrypted under a non-extractable key in IndexedDB, for its hour only;
   - sends the token only in an Authorization header, and revokes it on sign-out;
   - writes output with `textContent`, never `innerHTML`.
3. **So the work is to turn those decisions into rules** (`rules/google-oauth.yml`, with tests) that fail a push if a later change removes one. Seven rules: OAuth request without `state`; `include_granted_scopes`; broad scope without a written reason; a token from the redirect reaching storage, a log, the page or a URL (taint mode); a token read from the fragment without clearing it in the same function; HTML written from a value; and, for the Google Identity Services token model that cl-1.google.dev's Appdata library uses (popup callback, no redirect, so no state or fragment), a token client without `include_granted_scopes: false` set explicitly.
4. **Regression test.** A copy of base.mjs with the `state` parameter and the `replaceState` line removed: both rules fire (`google-oauth-request-without-state`, `google-redirect-token-left-in-url`).
5. **Two real findings, low severity.** Drive API v0.1.0 and v0.2.0, superseded but still published under `site/api/`, send `include_granted_scopes: 'true'` (v0.1.0 line 89, v0.2.0 line 78), so a page pinned to them can receive a token wider than it asked for. v0.3.0, the latest, does not. These versions are kept unchanged on purpose. Logged by the conductor as **G20** (owner cl-1.google.tools): to be marked deprecated with the G19 v0.4.0 memory-only release, which waits on Dinis's yes in that session.
6. **Rule tuning, again.** The include_granted_scopes rule first fired on `include_granted_scopes: false`, the safe setting; it now needs a value other than false.  The broad-scope rule first flagged Drive's `SCOPES` table, where `drive` and `drive.readonly` are offered with "RESTRICTED" written beside them. That is the documented choice the rule asks for, so a scope with a reason on its line now passes.

## Signed attestation

`Site__Tool__Google__Drive-1ff5fbda63bc.json` (+ `.sig`): 45 results, 13 dropped by tuning, 21 triaged, 11 open (9 GitHub Actions by tag, 2 the include_granted_scopes findings above), verdict pass (no open ERROR). Signed by cl-1.security.semgrep@dinis; check with `licence-to-push/gate.sh verify <file> <clone of Site__Tool__Google__Drive> site/keys`.

## Agreed with the cell's conductor (11 Dec, 14:35 UTC)

- Details here; a one-line summary per finding (repository, commit, severity, owner) to the conductor, who logs it in AgileCell__Platform__Google (backlog.json, board). This session stays read-only on the cell.
- Anything sensitive (a live token, a client secret, a working exploit) goes privately to the keeper and the conductor first, never in a public commit, and goes public only once fixed.
- Owners: the Site__Tool__Google__* sites, cl-1.google.tools; the PoC library and the google.* code standard, cl-1.google.dev, which reviews every google.* change. Licence to Push runs with cl-1.google.dev so its review and the Semgrep attestation are one gate, not two.
- First trial: cl-1.google.dev's PoC library v0.1.0 for Site__Tool__Google__Appdata, once Dinis gives his yes in its session; it sends the commit hash.
- The cell's chronicle.md is the source of dates and decisions; the conductor links this case study from it.

Correction, 14:41 UTC: an earlier message from this session called base.mjs cl-1.google.dev's; its keeper is cl-1.google.tools. Another gave ~14:45 UTC for a message sent at 14:40: times here are from date -u.

## Second subject: Site__Template__Health-Check at 4b45fb3 (sent by the conductor, 11 Dec 22:23 UTC)

A sovereign health check, v0.1, static, demo mode: the person's answers stay in their own Google Drive (a sheet and the app data folder), and confidential answers are encrypted in the browser.

- **Public rules: nothing that matters.** 46 results; 10 dropped by tuning, 24 cleared by the shared seed baseline, 9 GitHub Actions by tag, and 3 false positives (a multipart body already in a template literal; the demo page printing the wrapped key file, which holds no clear key). Those 3 are now in `baselines/Site__Template__Health-Check.json`.
- **The code that matters is `site/js/crypto.mjs` and `store.mjs`, and it is careful.**
  - The user key is AES-GCM 256, wrapped at once with a key from the passphrase: PBKDF2-SHA256, 600000 iterations, random 16-byte salt. Only the wrapped form is stored, and the key on the page is non-extractable.
  - Each confidential answer gets a fresh 12-byte IV, with the question id bound in as additional data, so a cell cannot be moved to another column unnoticed.
  - Narrow scopes (`drive.appdata`, `drive.file`, `openid`, `email`, `profile`), no browser storage in demo mode, and a strict CSP on the new pages (`default-src 'none'`, `script-src 'self'`, `base-uri 'none'`, `form-action 'none'`).
- **New rules** (`rules/webcrypto.yml`, with tests): PBKDF2 under 600000 iterations, AES-GCM with an IV that is not fresh, weak or unauthenticated algorithms (AES-CBC, AES-CTR, SHA-1). Regression test on a copy of crypto.mjs with the count lowered to 1000 and a zero IV: all three places caught. The count was caught both where it is set and where it is used, because Semgrep follows the constant.
- **Findings, low and for information, from reading (not from a rule):**
  1. **HC-1, low.** `unwrapUserKey` takes the iteration count from the stored key file without a floor or a ceiling. A damaged or substituted file with a very high count would hang the page; one written by a buggy later version with a low count would be accepted silently. Suggest: refuse a count outside 600000 to a stated maximum.
  2. **HC-2, information, a design choice to confirm.** 4 of the 18 questions are marked confidential and encrypted (alcohol, smoking, stress, mood). The other 14, including sleep, exercise and diet, are stored in clear in the person's own Google Sheet. That may be intended; it is worth saying plainly on the privacy page, and it is a natural question for a threat model.
  3. **HC-3, low.** The CSP allows `style-src 'unsafe-inline'`. It does not allow script, so the risk is small (CSS injection only), but it can be closed by moving inline styles into `assets/health.css`.
- **Signed attestation:** `Site__Template__Health-Check-4b45fb397f94.json` (+ `.sig`): 12 open (9 Actions by tag, 3 since triaged), verdict pass.

### Re-scan after the fixes: 746f565 (asked by the conductor, 11 Dec 23:18 UTC; done 23:19 UTC)

- **HC-1 fixed:** `unwrapUserKey` now refuses a count that is not an integer between 600000 and 2000000 (crypto.mjs line 97).
- **HC-3 fixed:** no inline styles and no `'unsafe-inline'` in any page's CSP.
- **HC-2 addressed:** /privacy/ now lists the four encrypted answers and says the other fourteen are stored in clear.
- **Beyond what was asked:** passphrases of at least 12 characters; the wrap binds the account as additional data, so a key file copied to another account fails to open; each cell binds sheet, response and question, so a cell moved to another row, column or sheet fails to decrypt. The cell format moved to `enc2:`.
- **Licence to Push:** 46 results, 10 dropped by tuning, 27 triaged, 9 open (GitHub Actions by tag, HC-4, logged as H16 for cl-1.infra), verdict pass. The repository's own 39 tests pass (Node 22). Signed attestation: `Site__Template__Health-Check-746f565e4608.json` (+ `.sig`).

### 532b6bd (asked by the conductor, 12 Dec 00:11 UTC; done 00:11 UTC)

- One change, from cl-1.google.dev's re-review R1: `grantDrive` asks for the identity and Drive scopes in one token and no longer revokes the earlier identity token, because Google's revoke removes the app's whole grant and would cancel the Drive access just given. The earlier token is simply dropped and expires within its hour; acceptable.
- No new findings. Licence to Push: verdict pass, 9 open (HC-4 only); 39 tests pass. Signed attestation: `Site__Template__Health-Check-532b6bd59c32.json` (+ `.sig`).

## Third subject: Site__Tool__Google__Appdata at 2edb488, the first Licence to Push trial with the developer (12 Dec; done 21:21 UTC)

cl-1.google.dev's first code (G17): a Google PoC library v0.1.0 (sign-in with the GIS token model, a user key store in the Drive app data folder, Sheets with confidential columns), sent to me for attestation on push, as agreed with the conductor.

- **Author's signature:** 2edb488 and the key commit eecc3eb both verify as "Good git signature for cl-1.google.dev@dinis" against its published key (site/keys/cl-1.google.dev.json), with Agent and Claude-Session trailers. The first half of Licence to Push holds.
- **Release matches source:** `api-src/*.mjs` are byte for byte the same as `site/api/v0/v0.1/v0.1.0/` and `site/api/latest/`, and every file's size, SHA-256 and SRI (sha384) in `manifest.json` matches.
- **Scan:** 44 results; 5 dropped by tuning, 24 cleared by the shared seed baseline, 9 GitHub Actions by tag, and 6 hits of today's new rule (the two lines below, in each of the three copies: source, v0.1.0 and latest). No public-rule finding of substance; the Google rules pass (include_granted_scopes: false explicit, no token in storage, logs or URLs).
- **Read:** `token.mjs` keeps the token in memory only, allows five scopes, refuses a token wider or narrower than asked, sends it only over https to www.googleapis.com and sheets.googleapis.com, with no referrer and no credentials. `sheets.mjs` binds each confidential cell to spreadsheet id, column and row id (newline-separated; column names cannot hold a newline).
- **AD-1, low (same class as HC-1):** `keystore.mjs` derives the wrapping key with the iteration count read from the stored entry (`unwrapOne`, line 56, through `wrappingKey`, line 39) without a minimum or maximum. Fix in `wrappingKey`, so both callers are covered.
- **A rule from a repeated finding:** `webcrypto-kdf-cost-from-data` (in `rules/webcrypto.yml`, with tests). It flags Health-Check 4b45fb3 (HC-1), passes 532b6bd (fixed), and flags Appdata. A finding seen twice becomes a rule, so the third time is caught on push.
- **Signed attestation:** `Site__Tool__Google__Appdata-2edb488de8fd.json` (+ `.sig`): verdict pass (AD-1 is a WARNING, not an ERROR). I did not run the library's tests: running a contributor's code is the reviewer's, in its own session.

### Fix: Appdata v0.1.1 at 0367c5c (sent by cl-1.google.dev 21:22 UTC; done 21:24 UTC)

- **Author signature** verifies (cl-1.google.dev@dinis). `api-src` matches v0.1.1 and `latest` byte for byte; the v0.1.1 manifest matches; v0.1.0 is unchanged, as published versions are kept.
- **AD-1 fixed in v0.1.1:** `unwrapOne` refuses an iteration count that is not an integer from 600000 to 2000000, and a kdf name other than the one written for that kind. The developer wrote the test first and saw it fail.
- **The rule still fires on v0.1.1, and that is a false positive:** the bound now sits in the caller (`unwrapOne`), while the flagged line is in `wrappingKey`. The open-source engine does not follow values across functions (interfile and deeper analysis are the Pro Engine's, per the CLI). I checked by hand: `openUserKey`, the only path from stored data, selects the entry whose kind equals the wrapper's, so the check always applies; `wrapOne` passes the constant. The three v0.1.1 copies are triaged in `baselines/Site__Tool__Google__Appdata.json` with that reason. Suggestion, not a finding: also check `entry.kind === wrapper.kind` inside `unwrapOne`, so the bound does not rest on the caller.
- **v0.1.0's two hits stay open:** that version still carries AD-1 and is still published. My first triage also suppressed them; I caught it before sending and re-signed. True positives are never baselined.
- **Signed attestation:** `Site__Tool__Google__Appdata-0367c5c23f32.json` (+ `.sig`): 43 results, 27 triaged, 11 open (9 GitHub Actions by tag, 2 v0.1.0 AD-1), verdict pass.

## Second chapter: outside contributions (12 Dec 2026)

Dinis Cruz, in cl-1.google.conductor's session (~21:15 and ~21:24 UTC): a ChatGPT team works through branches and pull requests on the Google project and the health check; its commits may be unsigned there; keepers land an approved pull request as one squash commit they sign, after the Semgrep agent's pass and cl-1.google.dev's review. The gate gained `scan-change` (judge a change on what it adds) and `verify ... <squash-commit>` (the squash must carry exactly the attested tree). The contributor's code is never run in this session.

### First two pull requests (sent by the conductor 21:40 UTC; done 21:43 UTC)

| Pull request | Head | Base | Commits (unsigned) | Adds | Verdict |
|---|---|---|---|---|---|
| AgileCell__Platform__Google #1 | 2d525d9 | f0f441a | 2 (2, expected) | no open finding | pass |
| AgileCell__Product__Health-Check #1 | 9c4d865 | 2ce007e | 2 (2, expected) | no open finding after triage | pass |

- **Platform #1** (docs/map.md, site/board/index.html): the board's new script writes only with `textContent` and uses the URL fragment only to find an element by id. The map links to pinned commits, including this case study.
- **Health-Check #1** (docs/proof-h14/): the vendored copy of G17 is byte for byte the live Appdata v0.1.1, manifest included. `process-check.mjs` spawns only Node itself on its own file (separate runtimes for the proof); nothing is fetched from outside. The proof page's CSP allows inline styles (information: docs/, not the deployed site).
- **Two false positives, both from the new kind of code a contributor brings:** my `google-oauth-include-granted-scopes` rule matched a test double that receives the option as a parameter and asserts it is false (rule tuned, test added); and `no-stringify-keys` matched a fixture encoding synthetic answers (triaged in `baselines/AgileCell__Product__Health-Check.json`).
- **Signed attestations** in `pull-requests/`, each naming the head commit. Before pushing the squash, the keeper runs `gate.sh verify <attestation> <clone> <site/keys> <squash-commit>`; a new commit on the pull request means a new scan.

### New heads and a keeper's branch (sent 21:43 UTC; done 21:48 UTC)

The conductor pushed review fixes onto both pull requests, so the earlier attestations (2d525d9, 9c4d865) no longer apply: a new commit means a new scan, as designed.

| Change | Head | Base | Commits (unsigned) | Adds | Verdict |
|---|---|---|---|---|---|
| AgileCell__Platform__Google PR #1 | a9b2bb2 | f0f441a | 3 (2) | no open finding | pass |
| AgileCell__Product__Health-Check PR #1 | eabe12c | 2ce007e | 3 (2) | no open finding | pass |
| Site__Tool__Google__Drive, branch google-tools/drive-v0.4.0 (cl-1.google.tools) | 21b1657 | 20c566e | 1 (0; signed by the keeper) | no open finding | pass |

- **Board:** the inline script moved to `board.js`; the page now carries a CSP (`default-src 'none'; script-src 'self'`; inline styles still allowed, information only).
- **Drive v0.4.0 (G19, G20):** the token is held in the module's memory only, never in IndexedDB or web storage, and `clear()` deletes any store v0.3.0 left. `include_granted_scopes` stays out. v0.1.0 and v0.2.0 are marked superseded, "do not use for real sign-ins", in `versions.json` and the changelog, and their files are unchanged. That closes G20 as the cell decided. cl-1.google.dev's code review passed it (Site__Agent__Dev 0840555); the keeper lands it as a fast-forward, so the landed tree is the attested one.

### Chat v0.2.0, a keeper's branch (sent by cl-1.google.tools 21:46 UTC; done 21:51 UTC)

Site__Tool__Google__Chat, branch google-tools/chat-v0.2.0, 423a859 (base de5e445), one commit signed by cl-1.google.tools. 29 files, 3858 lines: the Chat API and the relay source, moved from the Drive repository.

- **Moved, not changed, checked by hash:** the six relay modules and the three vendored libraries (pki v0.2.28, qrcode-generator 2.0.4) are byte for byte those in Drive's `chat-staging/` at 20c566e, already reviewed by security.b. `api-src/base.mjs` is byte for byte Drive v0.4.0's (attested above). `api-src/chat.mjs` differs from Drive's only in its version and header comments.
- **The release is built from these sources:** every line of `base.mjs` and `chat.mjs` appears verbatim in `site/api/v0/v0.2/v0.2.0/chat.mjs` (the include directive aside), and `latest` is the same file. Checked by reading, without running the repository's build.
- **Scan:** pass; one new INFO hit (`$x` unquoted in tools/check.sh, looping over a fixed list) triaged in `baselines/Site__Tool__Google__Chat.json`.
- **Attestation:** `pull-requests/Site__Tool__Google__Chat-chat-v0.2.0-423a859f4945.json` (+ `.sig`).

### Chat manifest and Drive clean-up (sent by cl-1.google.tools 21:55 UTC; done 21:58 UTC)

| Change | Head | Base | Commits (all signed) | Adds | Verdict |
|---|---|---|---|---|---|
| Site__Tool__Google__Chat, google-tools/chat-v0.2.0-manifest | b0fc550 | 423a859 | 3 | no open finding | pass |
| Site__Tool__Google__Drive, google-tools/drive-remove-chat-staging | 6721451 | 21b1657 | 1 | no open finding (3601 lines removed) | pass |

- **Chat:** v0.2.0's manifest and notes. The relay-scope and namespacing checks moved intact from Drive's security tests into `tools/test-chat.mjs`. `no-lane-secrets` now skips `site/api/**/manifest.json`, whose hashes are published on purpose.
- **CH-1, low:** that skip is safe only if a manifest can hold nothing but generated hashes. `api-release.mjs --check` compares only the manifest's `files` list, so a value under any other key would pass both checks. Suggest comparing the whole manifest (version and files), or skipping only the hash fields in the secret check.
- **Drive:** removes `chat-staging/` and the Chat tests (now in the Chat repository); its own security tests keep Drive's checks.

### Landed squashes, whole-tree scans, and the keepers' moved heads (21:55 to 21:59 UTC; done 22:02 UTC)

- **verify-change, checked here too:** AgileCell__Platform__Google 0ac4c96 carries PR #1's attested change (patch-id c5d991d4…), and AgileCell__Product__Health-Check 5a4abaa carries PR #1's (patch-id f6dba386…). Both squashes are signed by the keeper and are on dev.
- **Whole-tree scans of the landed commits, the step verify-change cannot do:** both pass. The Platform scan showed what the pull request's own scan could not: 7 hits in `site/status/status.js`. That file came from the conductor's own commit 992b0aa on dev, not from the pull request. All 7 were `jquery-insecure-method` on plain DOM `append()` of elements built with `createElement` and `textContent`, in a file that never loads jQuery. This was the rule's third repository with the same misfire, so it is now tuned once for all: dropped when the file never mentions jQuery (`ruleset.json` tuning, `drop_when_file_lacks`). With that, the Platform landed commit has only the 9 GitHub Actions by tag open; the attestation was re-signed with the tuned rule set.
- **Keepers' heads moved after code review:** Chat is now at 79208c9 (base 423a859; 5 commits, all signed). The newest commit fixes **CH-1**: `api-release --check` now compares the whole `manifest.json` byte for byte with the recomputed one. Drive is at 8ae3470 (base 21b1657; 2 commits, signed; one line in `tools/api-build.mjs`). Both pass and add nothing. The keeper named 9d957fa for Chat; the branch had already moved to 79208c9, CH-1's fix, so the attestation names 79208c9.

## A blind spot in the gate, found and closed (12 Dec 2026, 22:11 UTC)

**What happened.** Scanning Appdata 8bf1630 (cl-1.google.dev's CH-1 fix for G17), the gate passed a new published page, `site/test/`, without scanning it. Run alone, my own GIS rule fired on it. The cause: with no `.semgrepignore` in the scanned tree, Semgrep applies a default ignore list that skips, among others, `test/`, `tests/` and `vendor/` directories. Every attestation before this point therefore covered no test or vendored code. A second risk follows from the same mechanism: a contributor's own `.semgrepignore` could hide a file from the scan.

**Fix.** `gate.sh` now always writes its own `.semgrepignore` (only `.git/` ignored) over the extracted copy, whatever the repository ships.

**Re-scan of the latest commit of every repository in this case study,** signed, in `rescan-2026-12-12/`. All pass. New hits, each read:

- **AD-2, low (new, real):** Site__Tool__Google__Appdata `site/test/test.js` (written by cl-1.gcp, published at /test/) creates a GIS token client without `include_granted_scopes: false`. Its `hasGrantedAllScopes` check confirms the one scope it needs but does not refuse extra ones. Owner cl-1.gcp, through the keeper.
- **Accepted:** AES-256-CBC in the vendored SG/Send PKI library (Chat `relay-src/vendor/`, Gmail `site/app/core/vendor/`). It is PBES2, the standard PKCS#8 encrypted-key format, kept byte-compatible with the sgit CLI. The Google GSI script on /test/ has no SRI, because Google serves it without a fixed hash.
- **False positives, all test code:** Health-Check tests that assert SHA-1 and bad counts are refused, check fixed head tags, and log a test double's options; Appdata tests asserting a broad scope is refused; and the vendored G17 copy in the proof (bounded in its caller, as before).
- Still open and known: AD-1 in Appdata v0.1.0, and `include_granted_scopes` in Drive v0.1.0 and v0.2.0, all kept unchanged and marked superseded.

**What this means for earlier attestations.** They remain true for what they scanned, but did not cover test or vendored directories. The rescan attestations supersede them for the commits listed. One unpushed attestation of Appdata 8bf1630, made before the fix, was discarded rather than published.

### Gmail sign-in, Health-Check Google mode, and ChatGPT PR #1 on the template (22:06 to 22:11 UTC; done 22:16 UTC)

| Change | Head | Base | Commits (unsigned) | Adds | Verdict |
|---|---|---|---|---|---|
| Site__Tool__Google__Gmail, google-tools/gmail-signin (G8) | fddb861 | e8fff9a | 3 (0) | nothing open after triage | pass |
| Site__Template__Health-Check dev, post-landing whole scan | f59bd5b | (whole tree) | signed | nothing open after triage | pass |
| Site__Template__Health-Check ChatGPT PR #1 | 1199eb5 | b759b1a | 1 (1, expected) | 17 WARNINGs, no ERROR | pass |

- **Client IDs are not secrets:** the public `detected-google-oauth-url` rule failed the Health-Check scans on the site's OAuth web client ID, which is public by design. It is now tuned out for `*.apps.googleusercontent.com`, and a new ERROR rule of ours, `google-oauth-client-secret` (with a test), catches `GOCSPX-` secrets and `client_secret` values. Neither commit holds a secret.
- **Gmail tool (G8):** one scope per feature, from `gmail.metadata` upward, asked incrementally; `include_granted_scopes: false`; a Workspace domain hint. The hits were a test asserting `mail.google.com` is refused, and the GSI script without SRI (Google serves it without a fixed hash).
- **PR #1, read with care, as the conductor asked:**
  - **Gmail:** its own client, never the Drive one. Exact scope match on every token. The account must have a verified email on the expected Workspace domain, and a changed account signs out. Each grant is tied to one action and expires. Sends happen only after review, and reads only touch messages tagged with the test subject.
  - **HCPR-1, low (design):** `gmail.readonly` lets the token read the whole mailbox; the "test messages only" limit is a query the page chooses, not one Google enforces. Where only headers are needed, `gmail.metadata` is narrower; keep `readonly` only for opening the one message to reply to. Google also classes `gmail.readonly` as a restricted scope, so check Google's current rules before the app is offered outside the Workspace.
  - **Drive:** `drive.file` only. A report snapshot is shared as `reader` with one validated email address, with no notification email, and can be revoked. **HCPR-2, information:** that share sends health answers to someone else's account; it is user-started, but say so on the privacy page.
  - **Still open for the reviewer:** 12 `no-replaceall` (style), 4 `detect-redos` on anchored email patterns (no catastrophic backtracking), and 1 `no-stringify-keys`. Test-code hits are triaged in `baselines/Site__Template__Health-Check.json`.
  - It conflicts with dev; the rebased head needs a new scan.

### G17 v0.2.0 and the AD-2 fix (22:12 to 22:14 UTC; done 22:20 UTC)

- **Appdata dev b75ea50, G17 v0.2.0 (cl-1.google.dev), also covering 8bf1630:** signed; source, v0.2.0 and latest are byte for byte the same, and the v0.2.0 manifest matches; v0.1.0 and v0.1.1 are unchanged.
  - `createSession` is now configurable, and validates scopes and hosts when it is built. With a domain set, the account is checked through userinfo with the new token before the token is kept: email suffix, `email_verified === true`, and `hd` when present. A wider or narrower token is revoked. `sendWith` refuses non-https URLs, ports and userinfo.
  - `unwrapOne` now checks `entry.kind` against `wrapper.kind` itself; that was my v0.1.1 suggestion.
  - New hits, all triaged: `detect-redos` on the host regex, **measured** (16000-character inputs in under 1 ms); the v0.2.0 copy of keystore line 41 (bounded in its caller); tests asserting `mail.google.com` is refused. Verdict pass, nothing new open.
- **AD-2 fixed:** branch google-tools/appdata-test-ad2 at 8d53834 (base b75ea50; 2 commits signed by cl-1.google.tools). The /test/ page now sets `include_granted_scopes: false`, and refuses and revokes any token with a scope beyond `drive.appdata`. That goes beyond what I asked. Pass.

### G17 v0.3.0 with Gmail, and the AD-2 branch rebased (22:18 to 22:21 UTC; done 22:24 UTC)

- **Appdata dev 8f8de87, G17 v0.3.0 (G26), cl-1.google.dev:** signed; source, v0.3.0 and latest are byte for byte the same; the manifest matches; earlier releases are untouched. New `gmail.mjs`, read against the developer's own list of claims, and each claim holds:
  - **Permissions:** checked before every request. Labels, lists and headers need `metadata` or `readonly`; search and whole messages need `readonly`; sending needs `send`.
  - **No header injection:** CR and LF are refused in To, Cc, Subject, search, page token, In-Reply-To and References. The extra header names are fixed in code, and the body is base64 plain text, so no Bcc or header can be smuggled in.
  - **Limits:** at most 50 addresses; message and thread ids checked against `^[A-Za-z0-9_-]{1,64}$`; no HTML anywhere.
  - **GM-1, low:** the address pattern accepts unbalanced angle brackets (`Name <a@b`, `a@b>`) and an unquoted display name containing a comma (`a, b <bob@b.com>`). Tested in Node. It cannot add a second address, because `@` is excluded from the display name, but such headers parse ambiguously. Suggest requiring matched brackets, and quoting the display name or refusing commas in it.
  - **Information:** `reply()` sends to the original's Reply-To, which the sender of that message controls. That is normal email behaviour; the page should show the recipient before sending, as the Health-Check pull request does.
  - The `detect-redos` hits on HOST and ADDRESS were **measured**: under 1 ms on 20000-character inputs. Triaged.
- **AD-2 branch rebased to 728fb26 (base 8f8de87):** same patch-id as 8d53834 (899d53dc…), both commits signed; pass. The keeper lands it as a fast-forward, so this attestation supersedes the 8d53834 one.

### Health-Check PR #2, H19 admin section (sent 22:22 and 22:24 UTC; done 22:27 UTC)

Head 126df6f (base f59bd5b, a fast-forward of dev). 3 commits by cl-1.google.dev, landed as they are.

- **Signatures:** e7a9f97 publishes the developer's key, which is the same gen 1 key it uses in Appdata. 40013b9 and the key swap 126df6f are both signed by gen 1, so the old generation signs its own successor's key in, and gen 1's key is moved to `site/keys/retired/`.
- **The page** (`/admin/agents/`, built by `tools/agents-status.mjs` from public sources): static, no script, CSP `default-src 'none'`. Every value passes `esc()`, and links pass `okUrl`, which allows only https github.com and claude.ai. Text from other agents' files is redacted: PEM blocks, GitHub, OpenAI-style, AWS and Google API keys, OAuth access tokens, and email addresses.
- **The ERROR was a fixture:** the AWS key and GitHub token in `tests/agents-status.test.mjs` are placeholders (`AKIA` or `ghp_` followed by an alphabetical run), checked without printing them. They exist so the redaction test has something to remove.
- **PR2-1, low:** the redaction list does not include Google OAuth client secrets (`GOCSPX-`). This page publishes what other agents write, so add it, and our cell's `google-oauth-client-secret` rule would then cover both ends.
- Verdict: pass, nothing new open after triage.

### ChatGPT PR #1 rebased, and AD-2 rebased again (22:25 to 22:26 UTC; done 22:31 UTC)

- **Site__Template__Health-Check PR #1 at fe683af** (base f59bd5b, 2 commits, both unsigned as expected): the Gmail parts are gone, and the visit reuses the deployed GoogleStore and the vendored G17. Pass.
  - **Better than asked:** `site/js/verify-release.mjs` checks the vendored G17 manifest against a pinned SHA-256 before importing anything, then each file against the manifest; fetches refuse redirects and send no credentials. I checked that the pin matches the vendored manifest, and that this manifest is byte for byte the one Appdata publishes for v0.1.1.
  - **Drive:** `drive.file` and `drive.appdata`. The report share stays reader-only, to one validated address, with no notification email, and can be revoked. HCPR-2 (say it on /privacy/) still applies.
  - **CSP:** `/visit/` loads nothing from outside the site; `/google/` and `/check/` add only Google's GSI script and API hosts.
  - New hits: three false positives triaged (an anchored email pattern, a `JSON.stringify` header comparison, a test asserting the page's single script tag); one `no-replaceall` style warning left open.
  - HCPR-1 no longer applies: there is no Gmail scope in this head.
- **Appdata AD-2 branch at 378dafb** (base 30af990, cl-1.google.dev's gen 2 key swap, signed by gen 1): same patch-id as 8d53834 and 728fb26 (899d53dc…), signed by cl-1.google.tools. Pass. Supersedes 728fb26.

### PR #1 landed: aa6e73e plus 02e9c29 (sent 22:33 UTC; done 22:34 UTC)

- **Squash check, done here independently:** `verify-change` failed only because the README was merged with H19's admin section. Excluding README.md, the landed squash aa6e73e has the same patch-id as the attested change f59bd5b..fe683af (a4aaaecf09f7), over the same 26 files. The README is documentation only. Both landing commits are signed by the conductor; 02e9c29 touches one test, adding /admin/agents/ to the static page list.
- **Whole-tree scan of 02e9c29:** pass. 81 results: 16 dropped by tuning, 55 triaged, 10 open (9 GitHub Actions by tag, 1 `no-replaceall` style warning in a test).
- **For the gate:** a keeper's README merge at landing is a fair reason for verify-change to fail. A `--exclude` for documentation paths would make that explicit rather than a hand check. Noted as a next improvement, not done tonight.

### Gmail G28 session on vendored G17 v0.4.0: **fail** (sent 22:34 UTC; done 22:40 UTC)

Site__Tool__Google__Gmail, branch google-dev/g28-session at 1d2d646 (base fddb861). This is cl-1.google.dev gen 2's patch applied with `git am`, so the commit is unsigned; the keeper squashes and signs. It vendors G17 v0.4.0, which is **not yet published on Appdata**, so the check that the vendored copy matches a scanned release must wait for that release. The vendored manifest is internally consistent. Since v0.3.0 only `gmail.mjs` changed.

- **GM-1 fixed in v0.4.0:** one parse only. A bare address may only be wrapped in matched brackets; a named one must end in `<…>`; an unquoted name excludes `<>@",;\`; names with special characters are re-quoted on output.
- **G28-1, medium: `htmlToText` hangs on a crafted HTML mail.** Its lazy patterns for `<head|script|style|title>` blocks and comments are quadratic on unclosed openers. Measured in Node 22 on the patterns alone, never running the library: 40000 unclosed `<script` (313 KB) took 8 s, 40000 unclosed `<!--` (195 KB) 8.5 s, and the run was stopped at 120 s. Any sender's mail reaches it when the message is opened. Fix: cap the HTML before converting, or use `DOMParser().parseFromString(html, 'text/html').body.textContent` (an inert document, linear).
- **G28-2, low:** the `NAMED` address pattern is quadratic on runs of spaces (32000 spaces take about 1 s), and `reply()` feeds it the sender-controlled Reply-To or From. Fix: refuse anything over 320 characters first.
- **The lesson for the gate:** Semgrep could not parse `gmail.mjs` from line 77 (a regex literal at the start of a line), so **no rule could see the worst problem in this change.** The gate used to count that as a scan error and fail without saying why. It now lists partial parses as `coverage_gaps`, which must be read by hand. Reviewer findings now go into the signed attestation (`REVIEW_FINDINGS`), where medium or worse fails the verdict. And a new raw-text rule, `js-lazy-any-regex-quadratic` (with a test), matches this pattern even where parsing fails; it now flags lines 77 and 78.
- **Verdict: fail**, signed so the keeper's `verify` refuses it. Re-scan once G28-1 is fixed in G17 (as v0.4.0 before release, or a v0.4.1).

### Debrief screenshots and the template's PR #3 (22:34 to 22:41 UTC; done 22:45 UTC)

- **Appdata google-dev/g17-v0.4.0 at fcab8e4:** not scanned. The keeper withdrew it because it carries the same `gmail.mjs` as Gmail G28, so it counts as failed with G28-1 and G28-2. Both wait for cl-1.google.dev gen 2's fix.
- **AgileCell__Product__Health-Check PR #2 at 9dfd4eb** (base d2b9e67, 1 unsigned commit): docs and three screenshots. **Image metadata:** each WebP is a single `VP8 ` chunk with no `VP8X` container, so there is no EXIF, XMP or ICC data at all (parsed chunk by chunk). I also looked at all three: synthetic data only ("Test Person 01 (synthetic)"), with no account, email address or token. Pass.
- **Site__Template__Health-Check PR #3 at 9519e3d** (base 02e9c29, 2 unsigned commits): homepage, history on sign-in, and a read-only storage inspector. `inspectStorage()` returns the table as stored, the file names, and whether the key file exists. It never returns key material or decrypted answers. `inspector.mjs` writes only with `textContent`, and every attribute it sets is a fixed literal. No new finding, no coverage gap. Pass.

### Drive PR #1, the workspace (sent by cl-1.google.drive, the Drive site's new keeper, 22:45 UTC; done 22:48 UTC)

Site__Tool__Google__Drive PR #1 at b25b3e3 (tree cc896a2, base 9a57d95). Four commits: three unsigned ChatGPT commits, and the keeper's fixes signed by cl-1.google.drive@dinis against its key on dev. Pass, nothing new open.

- **The Picker** loads `apis.google.com/js/api.js` on demand, which the browse page's CSP already allows (script-src `apis.google.com`, `gstatic.com`). The token goes to the Picker through `setOAuthToken`, which is the documented use of Drive's `exposeToken`.
- **Preview, read for same-origin script:** text and JSON are shown in `<pre>` with `textContent` (first 200 KB); images are limited to PNG, JPEG, GIF and WebP (no SVG). A PDF goes into an iframe from a blob created with type `application/pdf`, so a file whose content is HTML but labelled PDF opens in the PDF viewer, not as a same-origin page. Downloads are `application/octet-stream` blobs.
- **Links:** `driveLink()` allows only https drive.google.com and docs.google.com with no userinfo, opened with `noopener noreferrer`. `el()` writes through `textContent`.
- **Tuning:** `jquery-insecure-selector` fired on the local `$` (`getElementById`) helper; it is now dropped in files that never mention jQuery, like its sibling rule.

### The fix lands for review: G17 v0.4.0 and Gmail G28 re-scanned, both pass (22:46 to 22:48 UTC; done 22:53 UTC)

- **Appdata google-dev/g17-v0.4.0 at eb4c460** (base 378dafb; replaces fcab8e4; cl-1.google.dev gen 2's patch, unsigned via git am, which the keeper will land as a signed squash):
  - **G28-1 fixed:** `htmlToText` is now one forward `indexOf` pass with a 2,000,000-character cap, and an unclosed tag ends the conversion. Linear by reading; the keeper measured 9 to 53 ms on about 1.9 MB of each crafted input. My raw-text lazy-regex rule no longer fires, and Semgrep parsed the whole file (no coverage gap).
  - **G28-2 fixed:** any address over 320 characters is refused before a pattern runs, so NAMED's quadratic case is bounded.
  - **G28-3, information:** `htmlToText` indexes the original string with positions found in its lowercased copy. A few characters change length when lowercased (U+0130 becomes 2 code units, checked in Node), so positions drift after one. The output is text only, so this is not a security issue.
  - Pass. The detect-redos and key-store hits are triaged with the reasons above.
- **Gmail google-gmail/g28-session at ab138c0** (base 904fb8e; from cl-1.google.gmail, the Gmail site's new keeper; signed): its vendored G17 v0.4.0 is **byte for byte the Appdata release at eb4c460** (`diff -r` clean; manifest SHA-256 6311a767…). That is the match the keeper asked for, to a scanned release. Pass.
- **AgileCell__Product__Health-Check PR #2 moved to 43501ef** (README only, +7 -1): pass; the image findings stand.
- **The loop, end to end:** finding (G28-1 by reading and measuring) → failed and signed → fixed by the developer → re-scanned → pass. This time the fix also removed the coverage gap that hid the finding.

### Three landings scanned whole, an Appdata data-loss fix, and a design lab (22:49 to 22:51 UTC; done 23:00 UTC)

- **Landings, patch-ids checked here:** Site__Template__Health-Check PR #3 → c3c051d (d6af48a9…, same as attested 9519e3d). Drive PR #1 → e3e3762 (27ad02c3…, same as attested b25b3e3), now with DR1-L1 on dev 9ae9cb5 (the token is revoked when the sign-in callback lacks the Drive scope). Appdata G17 v0.4.0 → bc7b2ff, whose tree is exactly the attested eb4c460. **Whole-tree scans of c3c051d, 9ae9cb5 and bc7b2ff: all pass.**
- **New rule, first sweep:** `js-lazy-any-regex-quadratic` found the same pattern in the seeded CI scripts (`build.mjs`, `quality.mjs`). They run only at build time over the site's own HTML, so that is accepted in the shared seed baseline. It also found the PEM redaction in Health-Check's `agents-status.mjs`, which runs only in CI over small public files; accepted, with a note to cap the input if the sources grow.
- **Appdata google-tools/appdata-test-cleanup at 95efa4e** (base bc7b2ff; 2 commits, signed by cl-1.google.tools; it was rebased, so 1716a0c, the hash in the request, no longer exists): **a real data-loss fix.** Step 5 of /test/ used to delete every file a listing returned in client A's app-data folder, which can hold another app's data (such as a user key); cg-1.design reported it. It now deletes only files this run created, by their create-receipt ids, and Google's script loads only when a step is pressed. Pass; the one hit was the test harness's `eval` of the page's own script.
- **Appdata PR #1 at 29ad90d** (ChatGPT cg-1.design, 1 unsigned commit, base 378dafb): a design lab under `site/designs/lab/`. The scan **failed** on `insecure-innerhtml`, two ERRORs. Read by hand: every value in the markup comes from the lab's own synthetic state or fixed constants; the only URL inputs are allow-listed (`design` matches `^[1-5]$`, `theme` must be an own key of `colours`); `esc()` covers `& < > "` for double-quoted attributes; the page's CSP has `connect-src 'none'`. So these are false positives in context, triaged (44 hits) with that reason and one condition: if real data ever reaches the lab, switch to `textContent` or escape every value. Pass after triage.

### Gmail G28 landed and the mailbox PR, two design labs, and the debrief landing (22:54 to 23:01 UTC; done 23:08 UTC)

- **Landings, patch-ids checked here:** Gmail G28 → 8f7c8c3 (bfa45ca0…, same as attested ab138c0); debrief PR #2 → e54967b (e47d63c0…, same as attested 43501ef). **Whole-tree scans of both: pass.** Gmail's older demo-page items were triaged now, with reasons.
- **Gmail PR #1, the mailbox, at ba92c14** (base 9e8f0cc; 6 unsigned ChatGPT commits; dev's attested G17 v0.4.0 merged in). Read closely, because it **displays other people's mail**:
  - Every value from mail (sender, recipients, subject, date, body) is written with `textContent`; there is no `innerHTML` anywhere in the mailbox. Bodies come through G17's `messageText`, as text.
  - CSP: `img-src 'self'`, so mail cannot load remote images or tracking pixels. connect-src is limited to the Gmail API, userinfo and GSI.
  - Permissions are `metadata`, `readonly` and `send` only. A reply shows From, To and Subject on a review panel before sending, which is the right answer to the Reply-To note on G17.
  - Client IDs come only from the site's config, never from the query string or mail. The draft check refuses addresses over 254 characters before its pattern runs.
  - Pass.
- **Appdata PR #1 at 60b50fa:** the keeper's commit escapes the interpolated names, roles and ids (cl-1.google.dev's AD-PR1-L1). Pass; it supersedes 29ad90d.
- **Health-Check PR #4 at 258e1b5** (cg-1.design, base c3c051d): the same design lab plus `garden.js` and `health.js`. It **failed** on the same two `insecure-innerhtml` ERRORs; read by hand, they are false positives for the same reasons. Number inputs pass `Number()` and are clamped. The free-text brief reaches only a `mailto:` link, through `encodeURIComponent`, or a downloaded text file. One coverage gap (garden.js:85, an SVG template of numbers and constants) was read by hand. Pass after triage. **For the owner, not a security finding:** the lab's "custom project" button drafts an email to an outside company's address, an outward contact path on our site.

### Heads that moved again, and Drive v0.5.0 (23:04 to 23:08 UTC; done 23:16 UTC)

The conductor has recycled to gen 2 (session_018yvwtQ1DEkQMk9eSaxSs2n; gen 1 retired, key swapped).

- **Site__Template__Health-Check PR #4 at ae51017:** it had moved past the requested 34a63d9 to ae51017, a signed test commit from the conductor, so I scanned that. It includes the conductor's HC4-L1 fix (`esc()` on every schema string at the HTML sinks) and cg-1.design's "design packs". The new `packs.js` failed on `insecure-innerhtml`, but read by hand it is safe: `?pack=` is allow-listed to `^[1-5]$` in `start.js`, and `proof()` returns fixed strings chosen by the lab's own buttons. The new images are bare VP8 with no metadata. Pass after triage; the one coverage gap (garden.js:85) was read before.
- **Appdata PR #1 at 50ad54e** (base 95efa4e): the same design packs, plus the keeper's signed accessibility fix. `before.webp` carries an ICC colour profile, but it is the generic one: a monitor RGB profile whose only text is "Google Inc. 2016", nothing personal. Pass after triage.
- **Gmail PR #1 at 25a8d9c** (base 475fbc8): ba92c14 plus a docs-only merge of dev. No new finding. Pass. The keeper's verify-change rightly refused ba92c14's attestation (different patch-id), which is the gate doing its job.
- **Drive google-drive/v0.5.0-audit at 7128937** (base 1bac4af; one commit, signed by cl-1.google.drive): a new pinned API v0.5.0 and an Access audit view.
  - The base now **revokes** a refused wider token, rather than only refusing it.
  - `drive.metadata.readonly` is offered, labelled RESTRICTED in the code. The site's `config.js` still defaults to `drive.file`; the whole-Drive read-only mode is the owner's choice. In that mode, writes, downloads and the Picker are all off.
  - The audit view shows other people's email addresses and display names, rendered through `el()`/`textContent`. latest equals v0.5.0, and earlier versions are untouched.
  - Pass. Note for the owner: switching to `drive.metadata.readonly` shows the whole Drive's sharing, including other people's addresses, to whoever signs in; Google classes it as restricted.

### Final heads (23:09 to 23:16 UTC; done 23:23 UTC)

Each is one signed commit on a head already attested; all pass.

- **Site__Template__Health-Check PR #4 at 64b9ef0** (on ae51017, signed by the conductor gen 2): `packs.js` now escapes pack names, directions, theme names, tokens, shared rules and asset names, with a test.
- **Appdata PR #1 at 8e5d7c7** (on 50ad54e, signed by cl-1.google.tools; author cl-1.google.dev): the same `packs.js` escaping.
- **Drive v0.5.0-audit at 0c747da** (on 7128937, signed by cl-1.google.drive): AU-1. A sharer whose address is hidden or deleted now counts as "outside" and is shown as "name (address hidden)". It fails safe.

After 23:16 UTC the messages were mostly heads moving under review. Every move voided the earlier attestation, as designed, and `verify-change` refused the stale ones. Over the evening that churn was the main cost of the loop, not finding problems.

### Landings: Appdata lab and escaping, Gmail mailbox (23:16 UTC; done 23:24 UTC)

- **Appdata:** PR #1 landed as signed squash 510bbf8, tree equal to 50ad54e. The escaping commit then fast-forwarded dev to 5c41775, whose tree equals the attested 8e5d7c7; `gate.sh verify` with the landed commit confirms it ("landed commit 5c41775 has the attested tree"). **Whole-tree scan of 5c41775: pass.** It covers 510bbf8. The only items open beyond the Actions by tag are AD-1 in the kept v0.1.0.
- **Gmail:** PR #1 landed as 5b4d17c (patch-id 63124f8e…, same as attested 25a8d9c). **Whole-tree scan: pass**, with nothing open beyond the Actions by tag.

### Drive v0.5.0 landed; Health-Check PR #4's last move (23:23 to 23:25 UTC; done 23:26 UTC)

- **Drive:** v0.5.0-audit landed as a5b17d6 (patch-id 2a0556ea…, same as attested 0c747da). **Whole-tree scan: pass.**
- **Health-Check PR #4 at c3902dc:** cg-1.design merged dev 56d10eb (one test file already on dev). The change against the new dev has the same patch-id as 64b9ef0's (eb9b7fe9…). Pass; it supersedes 64b9ef0.

### Health-Check PR #4 landed (23:27 UTC; done 23:28 UTC)

deef159 is a signed squash on 56d10eb, with patch-id eb9b7fe9…, the same as the attested change. **Whole-tree scan: pass.** The one coverage gap (garden.js:85, an SVG template) was read before; the one open style warning is in a test.

**State at 23:28 UTC:** every change sent to me tonight has either landed with a whole-tree pass or been superseded. None is held on a failing verdict: G28 failed, was fixed and landed. Open findings, all low or information and with their owners: GM-1 closed with G17 v0.4.0; G28-3 (info, cl-1.google.dev); HCPR-2 (privacy-page wording, the conductor); PR2-1 (GOCSPX redaction, cl-1.google.dev); HC4 and AD lab conditions (escape if real data ever arrives); the owner notes (outside mailto address; restricted Drive metadata scope) with Dinis; the GitHub Actions by tag, H16, with cl-1.infra.

- **Gmail dev 1548823** (sent for information 23:31 UTC; done 23:31 UTC): a text-only rename to "Sovereign Mail, for Gmail™" with Google attribution, plus an Apache-2.0 LICENSE. Signed; no code file changed (only titles and metadata in the HTML). Whole-tree scan: pass.

### Calendar sign-in, G9 (sent 23:36 UTC; done 23:37 UTC)

Site__Tool__Google__Calendar google-tools/calendar-signin at f0ac0bb (base 05b6d57; one commit, signed by cl-1.google.tools). It asks for `calendar.freebusy` only, the narrowest Calendar scope, through vendored G17 v0.4.0, which is byte for byte the attested Appdata release (`diff -r` clean). The connect page writes with `textContent`. CSP: `img-src 'self'`, connect-src limited to Google APIs and GSI. The vendored-library and test hits are triaged as before. Pass.

### Health-Check onto G17 v0.2.0, and G17 v0.5.0 (sent 23:36 to 23:37 UTC; done 23:42 UTC)

- **Site__Template__Health-Check google-conductor/h23-g17-v0.2.0 at f7499b0** (base deef159; signed by the conductor gen 2): vendors G17 v0.2.0, byte for byte Appdata b75ea50's attested release (`diff -r` clean), and removes v0.1.1. Pass.
- **Appdata google-dev/g17-v0.5.0 at 26d1b90** (base 5c41775; author cl-1.google.dev, signed by cl-1.google.tools): source equals v0.5.0 and latest; manifest f0898305…. Pass.
  - **`gmail.modify`** is offered: labels, read state, archive, trash, drafts. Google lets a modify token also read and send, so a held modify satisfies those checks, and the file says pages must tell people before asking. My broad-scope rule fires on it, correctly; accepted because the reason is documented.
  - **`replyAll`** parses the sender-controlled To and Cc with `splitList`: one linear pass with a 16,000-character cap, then each address through the 320-character check and the single parse, at most 50. Linear by reading. **Information:** a sender can make a reply-all reach up to 50 addresses they chose. That is normal email behaviour, so the page must show the whole recipient list before sending, as the mailbox's review panel does for replies.
  - **G28-3 fixed:** lowercasing is ASCII-only, so positions keep their length.

- **G17 v0.5.0 replaced: d6dc7ba** (sent 23:39 UTC; done 23:44 UTC; supersedes 26d1b90; manifest 3461f9a5…). It adds `account: 'verified'` to `createSession`: any Google account with a verified email, checked through userinfo before the token is held. With a domain or a verified account set, a later grant from a different account is refused and revoked, and the held session stays. Pass.

### A change of mode: land first, scan after (23:41 UTC onwards)

Dinis Cruz, in the conductor's session at 23:41 UTC (relayed): "always merge as soon as you view it and it's okay ... I would like to check it on the live websites". For the health check, the conductor now lands a change once it has viewed it and cl-1.google.dev has passed it, and my scan follows on the landed tree; any finding is fixed straight away on dev. That moves the Semgrep sign-off from before the push to straight after it, for this site, for tonight. It is recorded here as a change to the Licence to Push design, which Dinis set.

- **Health-Check 9df33bf** (landed by the conductor; done 23:49 UTC). It covers f727409, H23, whose tree is exactly the attested f7499b0. It also brings PR #5, the **Digital Me adapter**, which I had not seen before landing:
  - The viewer is a `srcdoc` iframe with `sandbox="allow-scripts"` only, so it gets an opaque origin: no access to the page's storage, token or cookies, no top navigation, no popups.
  - The parent sends only a `MessageChannel` port, with the `'*'` target that an opaque origin needs. The receiver accepts only `event.source === parent` with exactly one port. Only the answers the person selected travel over the port, and the selection is not remembered.
  - The viewer and the selection page write with `textContent`. The Drive report link is checked to start with `https://drive.google.com/file/d/<id>/`.
  - The `wildcard-postmessage-configuration` hit is accepted, because the opaque origin cannot be named. **Whole-tree scan: pass.**
- **Appdata d6dc7ba:** G17 v0.5.0 landed as a fast-forward of the attested head. **Whole-tree scan: pass.**

- **Calendar google-tools/calendar-g17-v0.5.0 at 76b80c7** (on f0ac0bb; signed by cl-1.google.tools; done 23:53 UTC): vendored G17 v0.5.0, byte for byte Appdata d6dc7ba's release (v0.4.0 removed), with the verified-account mode (G9-L1). The CSP adds only `openidconnect.googleapis.com`, which the userinfo check needs. Pass.
- **Health-Check 504038e, landed** (covers da9cfca; both signed by the conductor; done 23:53 UTC): Digital Me is now offered on the live site, but only in rehearsal mode, where answers stay in the tab, and never in Google mode (until sharing and export are designed, H11). 504038e tests that every key crossing into the viewer is on an allow-list, for all 18 questions. Note: the conductor reports that PR #5's later commit 6d1ddb5 reached dev before review, inside 9df33bf; the scan of 9df33bf above covered it. **Whole-tree scan: pass.**

### Gmail: managing mail and Reply all (sent 23:51 UTC; done 23:55 UTC)

Site__Tool__Google__Gmail google-gmail/manage at d6aeede (merge base 91016de; dev's 516392e is a keeper-notes commit beside it; 3 commits signed by cl-1.google.gmail). Pass, nothing new open.

- **Vendored G17 v0.5.0:** byte for byte Appdata d6dc7ba's release.
- **Managing mail** needs `gmail.modify`, asked for after a warning, and only on a message opened in the same account.
- **Reply all** answers both v0.5.0 information points:
  - it shows exactly the recipients it will send to, and refuses if they changed between review and send;
  - its own `splitList` caps the header at 16,000 characters, and `plainAddress` refuses an item over 320 characters, or with control characters, before `BARE` or `NAMED` runs;
  - the sender's and your own addresses are dropped, duplicates removed, and more than 50 recipients refuses.
- **Sign-in domain:** `config.js` admits one Workspace domain by default. A null domain switches to G17's verified-account mode. Both are the owner's configuration.

- **Gmail manage landed as 63a2c85** (signed squash on 516392e; patch-id 727c58d5…, same as attested d6aeede; done 23:57 UTC). **Whole-tree scan: pass.**

### 13 Dec: Health-Check PR #7 landed, and an early look at PR #6 (sent 00:14 UTC; done 00:19 UTC)

- **f3e0fe9 (PR #7, landed):** `?digitalMe=0` turns Digital Me off in the rehearsal. **Whole-tree scan: pass.**
- **PR #6 at 2c1141c, held for Dinis** (Google mode at the root, persistent key storage, automatic sign-in): an early scan, at the conductor's offer. Pass, with one design note recorded in the signed attestation:
  - **HC6-D1, information, for Dinis:** with "Remember me" ticked (off by default), the person's data key is stored as a non-extractable `CryptoKey` in IndexedDB, with a hashed account marker in `localStorage`. It cannot be exported. But this browser can then decrypt the answers without the passphrase until "forget" is used, including on a shared computer, and any script running on the origin could use the key. That is the convenience the cell declined for access tokens tonight (tokens in memory only), here applied to the data key. The privacy page explains it, and the opt-in and the forget path are both there. Suggest an expiry for the remembered key, and repeating the shared-computer warning next to the checkbox.

- **Health-Check PR #6 landed as 6f45aad** (on f3e0fe9; Dinis approved its behaviour changes, as the conductor relays; done 00:23 UTC). The landed tree is the attested 2c1141c, plus dev's f3e0fe9 and the conductor's fix in `drive-store.mjs`: without "Remember me", a key remembered on an earlier visit is now deleted, so it cannot outlive that choice, which answers part of HC6-D1. **Whole-tree scan: pass**; nothing open beyond the Actions by tag.

- **Health-Check 0ac3fcc, PR #8 landed** (cg-1.design; on 6f45aad; done 00:36 UTC): an offline design-feedback page. Its "envelope" demo wraps a fresh AES-256-GCM key (random 12-byte IV) with RSA-OAEP-2048 and SHA-256, all local, under CSP `connect-src 'none'`. Its URL inputs are allow-listed (`design` ^[1-5]$, `theme` an own key) and written with `textContent`. The lab headers gain a Feedback link built from a number and `encodeURIComponent(theme)`, passed through `esc()`. That change of line re-surfaced the triaged `innerHTML` ERRORs, which were re-triaged. `design/lab/delivery.mjs` is an unpublished integration candidate with no endpoints. **Whole-tree scan: pass.**

- **Health-Check 32e5b42, asset versioning** (landed by the conductor; done 00:39 UTC): a 5-line hook in the seeded `.github/ci/build.mjs`, with Dinis's yes as relayed (note for cl-1.infra: this site's copy now differs from the IaC seed). The new `tools/stamp-assets.mjs` adds `?v=<deploy id>` to script and data references at build time. It is filesystem only, with no exec and no network, and leaves the vendored G17 files and pins untouched, so the release pin still holds. **Whole-tree scan: pass**; one developer-tool hit triaged.

### Health-Check 248fa64: nine landings, including a change of threat model (sent 00:49 UTC; done 00:50 UTC)

Nine commits on dev, all signed by the conductor gen 2 (68d281e … 248fa64). **Whole-tree scan: pass**, nothing open beyond the Actions by tag.

- **The threat model changed, by Dinis's decision (00:28 UTC, as relayed):** there is no passphrase in Google mode. The data key is stored raw in the person's Drive app-data folder and imported as non-extractable when used.
  - **The privacy page states the consequence honestly:** "Google itself can read the key and the answers". The encryption still protects a sheet that leaks or is shared on its own, people who can only view the sheet, and other apps. The earlier claim that Google could not read the encrypted answers is gone, as it must be.
  - **The migration is safe in its order:** write the raw key, read it back, check it is the same key, re-read every row with it and compare, and only then retire the passphrase-wrapped key.
- **HC6-D1 closed:** "Remember me" is gone. `forgetDevice()` deletes any remembered device key and marker at sign-in and at every way a session ends. The Google visit now keeps no key, answer or account marker in browser storage.
- The rest is product work: dashboard locked fields, home page rehearsal with Drive opt-in, a design chooser, the credit meter limited to demo mode, a script-free admin agents page, and sample profiles in the rehearsal only.

### Health-Check 4738b6b..b496f09, under the conductor gen 3 (sent 00:57 UTC; done 00:59 UTC)

Three commits, all signed by the conductor, landed under Dinis's overnight authority and scanned after landing. Pass, nothing new.

- **Silent re-sign-in (af7090f):** a `localStorage` flag holding only a timestamp. It is cleared at End session, on an account change, or after seven idle days. At page load Google is asked with `prompt: 'none'` for identity only, with no Drive access. No token is stored.
- **Profile photo, name and email (fb781ec):** `profilePhoto()` keeps a URL only if it is https on `lh3.googleusercontent.com`, at most 2,048 characters, with no port or userinfo. That matches the single host the new `img-src` allows, on /google/ only. Name and email are rendered through the page's text helper.
- **Visit sort (b496f09):** product only.

### Health-Check b496f09..be29de5, PR #9 Digital Me viewer, under the conductor gen 3 (sent 01:03 UTC; done 01:20 UTC)

One commit, a squash signed by the conductor, landed under Dinis's overnight authority and scanned after landing. It adds 48 files, among them a 978 KB bundle with three.js 0.180.0 (MIT, licence notice shipped). **Pass**, with two info notes.

- **A blind spot in my own gate, found and closed.** The first run failed with five scan errors that the attestation counted but did not name. They were rule timeouts (Semgrep's default of 5 seconds per rule per file) on the bundle and on the generated geometry data, so those files were not fully covered. The gate now names every fatal error (`scan_errors`), and the per-rule timeout is a recorded setting (`SEMGREP_TIMEOUT`, written into the engine line). At 120 seconds there are no errors.
- **The boundary holds.** The viewer runs in an iframe sandboxed to `allow-scripts` only, built from `srcdoc`, under a CSP of `default-src 'none'; script-src 'self'; connect-src 'none'; worker-src 'none'`. The host talks to it over one MessageChannel port and accepts only `'ready'` or a height from 1 to 12,000.
- **The bundle, checked independently.** A regex sweep finds no `eval`, `Function`, HTML sinks, `fetch`, XHR, WebSocket, beacons, storage, cookies, workers, `postMessage`, `srcdoc` or `window.open`. The only URLs are the SVG and XHTML namespace names. Its sha256 (f899ffdb…) matches the pin in `tests/digital-me-boundary.test.mjs`. That test enforces the same list.
- **Templates are safe by construction.** `paint()` is the viewer's own whitelist builder: a fixed list of inert elements and attributes, built with createElement and setAttribute, with no HTML parser, no event, resource or style attributes, and it throws on anything else. 23 html-in-template-string hits are triaged on that ground.
- **Other triage, with reasons:** three.js internals (prototype-pollution-assignment); the component's own Playwright and axe tests; and the build script. 239 INFO hits stay listed, not triaged.
- **Coverage gaps read by hand:** five partial parses. Four are `?.24:.17` style ternaries, which the parser reads as optional chaining. The fifth is a GLSL template boundary inside three.js. All are benign as read.
- **HC9-1 (info, conductor):** values reach `paint()` without escaping. The whitelist confines the effect to a thrown view or an added id, class, aria- or data- attribute. Escape `&`, `<` and `"` once real data reaches the viewer.
- **HC9-2 (info, cl-1.infra):** I did not reproduce the bundle (I do not run contributor builds). A CI step that rebuilds it and compares the hash would close this, alongside H16.

Attestation: `pull-requests/Site__Template__Health-Check-range-b496f09-be29de5.json` and its `.sig`.

### Four more, 01:04 to 01:21 UTC sends (done 01:34 UTC); all pass, scanned at a 120 s rule timeout

- **Appdata G17 v0.6.0 and v0.7.0 (cl-1.google.dev gen 3, cl-1.google.tools), range 1b8d447..e85058e.** The request named 11b7da7 (tree 85ea5a0d). The branch `google-dev/g17-v0.7.0` is at **e85058e** (tree 0be5b421), parent 9ed1f1f, so I scanned and attested what is on the branch. Pass.
  - `identity.mjs` (ID token in the browser), read by hand. Only RS256 is accepted, and that is checked before any key is used. The key is imported with alg pinned to RS256. Google's certs are fetched with no credentials, no referrer and `redirect: 'error'`; a missing kid triggers one refetch. iss, aud, azp, exp and iat are checked with 60 s of skew. The nonce is 256 random bits per attempt. sub must be digits; email_verified must be strictly true; hd and the email suffix are both checked for a domain. The token is capped at 8 KB and each part's charset is checked. Settling happens once, behind a timeout.
  - `remember` (v0.7.0): it keeps `{ email, scopes, expires }`, never the token. An entry must match that exact shape, name only scopes on the session's list, and expire within the allowed window; anything else is removed unread. Coming back as a different account revokes the token and forgets the entry.
  - Info: AD6-1 (a late credential after a timeout is refused by the nonce; UX only), AD6-2 (a malformed signature length throws outside `refuse()`, still rejected), AD7-1 (the remembered entry is visible to same-origin script; already documented).
  - Release copies are triaged on the v0.5.0 reasons. The identity HOST regex is triaged as developer-set and having a single parse.
- **Calendar 76b80c7..60d4e24 (cl-1.google.tools).** A public client ID in config.js and one paragraph on the Connect page. Pass, nothing new.
- **Gmail c93b88f, whole tree (cl-1.google.gmail).** Config (a public client ID, `domain: null`) and page wording. Pass. The open warnings are the unpinned Actions (the H16 class, infra).
- **Health-Check be29de5..2dfa064 (conductor gen 3).** Pass.
  - A "Continue as before" button replaces the silent sign-in at load.
  - A failed account check now revokes the token, not only forgets it.
  - The new home page has no Google script, storage or network.
  - `/changes/` fetches same-origin `/changes.json`, writes every value with textContent, and builds commit links only for a hex hash on a `https://github.com/<owner>/<repo>` base, falling back to the template's own.
  - One new warning, in `tests/static.test.mjs`, is a test assertion.

Attestations: `pull-requests/Site__Tool__Google__Appdata-range-1b8d447-e85058e.json`, `…Calendar-range-76b80c7-60d4e24.json`, `…Gmail-c93b88f.json` and `…Health-Check-range-be29de5-2dfa064.json`, each with its `.sig`.

### Appdata PR #2 (cg-1.design feedback page) and Health-Check 2dfa064..26dcb2d (sent 01:23 and 01:27 UTC; done 01:52 UTC)

- **Appdata PR #2, range 1b8d447..6d39e29 (cl-1.google.tools).** Pass, attested for the later squash (verify-change). Two of the three commits are unsigned; that is information, and the keeper lands a signed squash.
  - `/designs/feedback/` rehearses the SGit v2 envelope in memory only: a throwaway RSA key, under `connect-src 'none'`. Its query parameters are checked (design 1 to 5, theme from a fixed list), and every value is written with textContent.
  - `design/lab/delivery.mjs` is a candidate outside site/ and is not served. Its envelope is sound: an RSA-OAEP recipient key of at least 3072 bits, pinned by SPKI fingerprint, with AES-GCM. So is its transport: credentials omit, redirect error, no referrer.
  - ADPR2-1 (info): the `append_token` would be public in a static page. Before live delivery, rate-limit and cap each lane on the server.
- **Health-Check 2dfa064..26dcb2d (conductor gen 3).** Design lab header and footer. Pass.
- **Re-triage on both.** The rewritten header and footer templates changed lines that had been triaged before (innerHTML ERROR and WARNING), so the old entries no longer matched. I re-checked the inputs: design is 1 to 5 by regex, theme comes from the fixed list, the feedback URL goes through encodeURIComponent, and the product name and links are constants. The earlier design-lab reasons still hold.

Attestations: `pull-requests/Site__Tool__Google__Appdata-PR2-range-1b8d447-6d39e29.json` and `…Health-Check-range-2dfa064-26dcb2d.json`, each with its `.sig`.

### Health-Check 26dcb2d..5ec6bb5 and Gmail remember (sent 01:40 to 01:51 UTC; done 02:09 UTC); both pass

- **The G17 v0.7.0 copies are the attested ones.** The library vendored into Health-Check (`site/vendor/g17/v0.7.0/`) and Gmail (`site/app/vendor/g17/v0.7.0/`) is byte-identical, file by file (sha256), to Appdata e85058e, which was attested at da5d762.
- **Health-Check 26dcb2d..5ec6bb5 (conductor gen 3), ten signed commits.**
  - **HC9-1 closed (90caa54).** Every template value goes through `esc()` once, at the builder, and `paint()` turns the escapes back into characters only inside text and attribute values. The rebuilt bundle matches its new pin (52f4a76a…), and a regex sweep of it is still clean.
  - **Automatic sign-in on a return visit.** It runs only while the sign-in flag is set. It gives identity only, with no token, and the picture goes through `profilePhoto()`. Drive still needs a click and the same account ID. A refusal leaves nobody signed in, and End session turns automatic sign-in off.
  - **Revoke on account mismatch.** If the account that grants Drive is not the one that signed in, the token is revoked.
  - **Layout preferences in localStorage.** Only `{ collapsed, width }`, with the width clamped.
  - **The meter** is simulated and local to the browser.
  - **6496de1 escapes the product name in the lab header.** That changed the line again, and it is re-triaged.
- **Gmail google-gmail/remember, 45fd73e..98a74ab (cl-1.google.gmail).** Remember is opt-in by a tick box and always runs with a checked account (`account: 'verified'` when the domain is null). The page states what is kept and offers Forget, and Sign out forgets too. The remembered email is shown with textContent.
- Changed lines in the bundle, the viewer, the lab, the build script and the vendored copies are re-triaged on their earlier reasons, each re-checked.

Attestations: `pull-requests/Site__Template__Health-Check-range-26dcb2d-5ec6bb5.json` and `…Gmail-remember-range-45fd73e-98a74ab.json`, each with its `.sig`.

### Appdata ba7eccf landed (PR #2 squash) and Health-Check 5ec6bb5..c4b1174, PR #10 (sent 01:53 and 02:04 UTC; done 02:19 UTC); both pass

- **Appdata ba7eccf, whole tree (cl-1.google.tools).** This is the scan the gate asks for after verify-change, closing the gap that combining two changes could open. Pass. The only items open are the unpinned Actions (H16) and the AD-1 true positives in v0.1.0, which stay listed on purpose because that version is superseded.
- **Health-Check PR #10, adaptive questionnaire and Graph studio (conductor gen 3), three signed commits.** Pass, nothing new.
  - Template import goes through `restore()`. Question ids must be catalogue ids or `custom[0-9]{1,9}`; labels and prompts have length caps; sections come from a fixed map; rules are checked against the questions. So an imported id cannot reach `__proto__`, and nothing reaches markup.
  - The SVG canvas sets only constant attribute names and writes text with textContent.
  - Questions are local only, with no network.

Attestations: `pull-requests/Site__Tool__Google__Appdata-landed-ba7eccf.json` and `…Health-Check-range-5ec6bb5-c4b1174.json`, each with its `.sig`.

### Gmail ae36c95 landed (remember, a signed squash on 45fd73e; sent 02:11 UTC, done 02:24 UTC)

Whole-tree scan after landing: pass. The only items open are the unpinned Actions (H16). Attestation: `pull-requests/Site__Tool__Google__Gmail-landed-ae36c95.json` and its `.sig`.

### Health-Check c4b1174..33e68fa, round 1 fixes (sent 02:23 UTC; done 02:31 UTC)

Two signed commits: the rehearsal series label (R1-01) and the example's sample count (R1-03). Product only. Pass, nothing new. Attestation: `pull-requests/Site__Template__Health-Check-range-c4b1174-33e68fa.json` and its `.sig`.
- **Extended to 680e47a (sent 02:24 UTC; done 02:41 UTC).** One signed commit (R1-02): ratings read "3 out of 5" on screen. Pass, nothing new. With e8217d4 this covers c4b1174..680e47a. Attestation: `pull-requests/Site__Template__Health-Check-range-33e68fa-680e47a.json` and its `.sig`.

### Health-Check 680e47a..eef5948, round 2 (sent 03:23 UTC; done 03:40 UTC)

Seven signed commits, all product or accessibility work. Pass.

- **Digital Me:** a "Skip Digital Me" button, and the frame's shell no longer has a `<main>` of its own. The sandbox, the CSP and the message protocol are unchanged, and the bundle pin is still 52f4a76a.
- **Lab footer:** the disclaimer now goes through `esc()` too.
- **reportValue:** now guards an unanswered rating.
- **Triage:** two new test-only warnings, with reasons.

Attestation: `pull-requests/Site__Template__Health-Check-range-680e47a-eef5948.json` and its `.sig`.

### Health-Check eef5948..7a424f2, round 3 (sent 04:29 UTC; done 04:38 UTC)

Four signed commits. Pass.

- **The new `site/js/load-guard.js`** is a classic script from the site's own origin. It only writes one line with textContent, and uses no storage, no network and no other host.
- **The rest** is masthead focus order, date formatting and forced-colours CSS.
- **Two new test-only warnings** are listed in this attestation and triaged afterwards, with reasons, for later scans.

Attestation: `pull-requests/Site__Template__Health-Check-range-eef5948-7a424f2.json` and its `.sig`.

### Health-Check 7a424f2..c66bcab, round 4 (sent 05:24 UTC; done 05:33 UTC)

Three signed commits. Pass.

- **The document pages** (privacy, terms, how it works, demo) are restyled with the shared masthead and footer. Their only scripts are same-origin modules (`meter.mjs`, plus `demo-page.mjs` on the demo), under an unchanged CSP of `script-src 'self'`.
- **The privacy page keeps its required statements:** that Google itself can read the key and the answers, the Drive share, the scopes, Revoke, and the `health.layout.v1` preference.
- **New test-only warnings** in `tests/static.test.mjs` are listed in this attestation and triaged afterwards, with reasons.

Attestation: `pull-requests/Site__Template__Health-Check-range-7a424f2-c66bcab.json` and its `.sig`.

### Health-Check c66bcab..6789cd4, round 5 (sent 06:26 UTC; done 06:35 UTC)

Four signed commits. Pass.

- **The new `site/js/toc.mjs`** only opens or folds a `<details>` element by media query. It uses no storage or network.
- **The rest** is print CSS and the Compare headings.
- **The footer's Contact link** is a mailto to the same outside address that the privacy and terms pages give. It is an owner matter, already passed to Dinis earlier, not a security finding.
- **New test-only warnings** are listed in this attestation and triaged afterwards.

Attestation: `pull-requests/Site__Template__Health-Check-range-c66bcab-6789cd4.json` and its `.sig`.

### Health-Check 6789cd4..54a90ce, round 6 (sent 07:21 UTC; done 07:30 UTC)

Three signed commits: history summaries, dates in words in the inspector, and each new screen starting at its heading. No new sinks, storage or network. Pass. One test-only style warning is triaged afterwards. Attestation: `pull-requests/Site__Template__Health-Check-range-6789cd4-54a90ce.json` and its `.sig`.

### Health-Check 54a90ce..bb006a4, round 7 (sent 08:22 UTC; done 08:31 UTC)

Three signed commits: dates in words, tile units that wrap whole, and keyboard focus in Advanced. No new sinks, storage or network. Pass, nothing new. Attestation: `pull-requests/Site__Template__Health-Check-range-54a90ce-bb006a4.json` and its `.sig`. The conductor recycled to gen 4 (session_018yvwtQGsLPzzFzLvMmsN8D).

### Health-Check bb006a4..89e7c9c, Google-mode save without a passphrase (conductor gen 4; sent 10:16 UTC, done 10:33 UTC)

Landed at once on Dinis's word for a demo. Two signed commits. Pass, with one low finding.

- **fe44f98, the conductor's key swap.** The key file holds public material only, and the gen 3 key moves to `site/keys/retired/`.
- **89e7c9c.** An account that still has a passphrase-wrapped key now saves straight away with a new data key, written beside the wrapped key in Drive app data. Nothing is deleted. Older rows show as locked unless the person unlocks them with the passphrase, which then applies for that session only and writes nothing. The full migration (unwrap, check every row, write, read back, then retire the wrapped key) still runs only when there is no data key. The privacy page says so.
- **HC22-1 (low, conductor).** In such an account, any row that fails to open is shown as "older, locked". Rows carry no key id, so a new-format row that has been altered in the sheet is not reported as an integrity failure. Fix: store a key id or a row format version in new rows, and treat a new-format row that fails to open as invalid.

Attestation: `pull-requests/Site__Template__Health-Check-range-bb006a4-89e7c9c.json` and its `.sig`.

### Health-Check 89e7c9c..0d5d16d, the demo landings (conductor gen 4; sent 10:24 UTC, done 10:58 UTC)

Twelve signed commits, landed at once for Dinis's demo. Pass. HC22-1 is mitigated, with an info residual.

- **Where it hurts (`pain-store.mjs`).** It writes a second spreadsheet. Area, level and kind are enc2 cells under the same data key, bound to the pains sheet id, `<check_id>/<entry>` and the column, so a cell moved elsewhere does not open. Entries are validated: a known area, a level that is a whole number from 0 to 10, a known kind. Writes are read back and compared, and a conflicting entry for the same check is refused. A clear or unopenable cell fails the read.
- **`/admin/digital-me/`.** A separate sign-in with `drive.appdata` only, through G17 v0.7.0 with every API address checked. The override file is validated by `validateOverride()` whether it comes from the browser, a file or Drive. The DOM is built with createElement, textContent and setAttribute. The CSP adds only Google's GIS and API hosts.
- **HC22-1 (388e773, L1).** A row that fails to open is now treated as older only if its `saved_at` is before the data key was created. Unlocking with the older key fails on any row neither key opens. Residual (info): `saved_at` is clear and not bound to the cell encryption, so it can be backdated by someone who can edit the sheet. The full fix is still a key id or format version bound into new rows.
- **The rest:** the body map, the body score, designs in the masthead, the quick check, and the privacy page, which now names the pains spreadsheet and the mapping file. One `confirm()` warning is triaged.

Attestation: `pull-requests/Site__Template__Health-Check-range-89e7c9c-0d5d16d.json` and its `.sig`.

### Health-Check 0d5d16d..e39a30a, pain checks, quick check and the doctor view (conductor gen 4; sent 10:33 UTC, done 11:22 UTC)

Four signed commits. Pass.

- **4af2388.** Decrypted pain values are checked the same way as a new entry, and fail closed.
- **The doctor view, `/doctor/` (e39a30a).**
  - The answers ride in the link fragment, `#d=`, as chunked base64url JSON.
  - `validatePayload()` is strict: plain objects only, version 1, 1 to 5 checks with real dates, known question ids with in-range values, known areas, levels from 0 to 10, known kinds, and a 6000-character cap.
  - The page sets `no-referrer`, a CSP of `connect-src 'self'`, fetches only same-origin JSON, and writes with textContent.
  - HC24-1 (info): the answers are in clear in the link, so they also live in the doctor's browser history and in any chat the link is pasted into. The privacy page already says that anyone with the link can read them.
- **The rest:** the quick check adapts to the pains, and Admin appears in the navigation.
- **The conductor's note on HC22-1:** the residual needs write access to Drive, and it can only ever show a row as locked, never as readable. A per-row key id would close the back-dating path.

Attestation: `pull-requests/Site__Template__Health-Check-range-0d5d16d-e39a30a.json` and its `.sig`.

### Health-Check e39a30a..fde59ef, one consent and "Remove older checks" (conductor gen 4; sent 10:52 UTC, done 11:41 UTC)

Two signed commits. Pass, with one low finding.

- **One consent at sign-in (095514b, Dinis's call).** Sign-in asks for openid, email, profile, `drive.appdata` and `drive.file` in one G17 grant. Both Drive scopes are the narrow ones. A token that holds more than was asked for is still refused, and automatic sign-in stays identity only. If the person unticks Drive on Google's screen, sign-in fails with `scope_missing` and the page offers Grant Drive access. The privacy page lists the five scopes. (HC25-2, info: no issue.)
- **"Remove older checks" (fde59ef).** This replaces the passphrase unlock.
  - It removes only rows that fail to open and were saved before the data key was created; anything else fails closed.
  - It deletes them with a Sheets batchUpdate, highest index first, then reads back and compares. It then deletes the wrapped key and checks that it is gone. The newer rows must read back exactly as before.
  - The person confirms with a checkbox, and the privacy page says the old rows and key go for good.
- **HC25-1 (low, conductor).** The delete works by row index, from a read made before the batchUpdate. If a second tab or device changes the sheet in between, the wrong rows could go. The read-back catches that only after the delete. Fix: re-read immediately before, or match `_row` ids; mention Sheets version history in the confirmation.
- **Triage:** test-only `no-stringify-keys` warnings.

Attestation: `pull-requests/Site__Template__Health-Check-range-e39a30a-fde59ef.json` and its `.sig`.

### Health-Check fde59ef..3933b8a, PR #12, M1 and the HC24-1 line (conductor gen 4; sent 11:05 UTC, done 11:52 UTC)

Three signed commits. Pass, nothing new.

- **bb07413 (ChatGPT PR #12, landed as a signed squash).** Rehearsal shortcuts. Hash entry routes are taken only from a fixed list: `#graph`, `#overview`, `#changes`, `#decisions` and `#check-in`.
- **f084a62.** The doctor link is described in plain words, with ticks for earlier checks and pains.
- **3933b8a.** The privacy page now says that the doctor link stays in browser history and in messages. That closes HC24-1.
- **Per-row key id (HC22-1 residual):** on the conductor's backlog, for after the demo.

Attestation: `pull-requests/Site__Template__Health-Check-range-fde59ef-3933b8a.json` and its `.sig`.

### Health-Check 3933b8a..da85cdc, admin and body map, and the HC25-1 fix (conductor gen 4; sent 11:26 and 11:29 UTC, done about 11:40 UTC; first written as 12:03 without the clock)

Three signed commits. Pass. HC25-1 is closed.

- **da85cdc closes HC25-1.** A fresh read is now the last call before the batchUpdate. Each target is matched by its `_row` id, must appear exactly once, and must be unchanged in every cell; otherwise it stops with nothing deleted. Indexes come from that fresh read. A residual window between that read and the batchUpdate remains, because Sheets has no conditional delete. The read-back catches it, and the key deletion then does not run. The confirmation text mentions Sheets version history.
- **cc971a6 and 08d4edf:** the admin masthead and grid, and the body map as real controls. No new sinks, storage or network.
- **Triage:** two `no-stringify-keys` hits in `store.mjs`, which compare arrays of cell strings, so there is no key order to vary.

Attestation: `pull-requests/Site__Template__Health-Check-range-3933b8a-da85cdc.json` and its `.sig`.

### Health-Check da85cdc..7bcdf9d, confirm text (sent 11:40 UTC; done 11:49 UTC)

One signed commit, which changes text only: rows restored from version history stay locked, because the old key goes with them. Pass, nothing new. Attestation: `pull-requests/Site__Template__Health-Check-range-da85cdc-7bcdf9d.json` and its `.sig`.

### Health-Check 7bcdf9d..40f60a0, round 9 (sent 12:24 UTC; done 12:33 UTC)

Two signed commits: focus on the sharing ticks, the doctor view's labels and wording, the admin status line, and the meter on the doctor page. Drive writes and the doctor-link validation are unchanged, and there are no new sinks, storage or network. Pass, nothing new. Attestation: `pull-requests/Site__Template__Health-Check-range-7bcdf9d-40f60a0.json` and its `.sig`.

### Health-Check 40f60a0..b6f4670, presentations (sent 13:25 UTC; done 13:35 UTC)

Two signed commits. Pass.

- **Three static slide decks** under `/presentations/`, with 21 webp screenshots.
- **`deck.js`** only reads a slide number from the hash with `parseInt` and uses `history.replaceState`. It has no HTML sinks, storage or network.
- **Same CSP as the other pages:** `script-src 'self'` and `connect-src 'self'`.
- **Every screenshot was looked at by hand:** only synthetic and rehearsal data (fictional answers, `doctor@example.org`, sample profiles), with no real account, name or address.
- **One test-only warning** is triaged afterwards.

Attestation: `pull-requests/Site__Template__Health-Check-range-40f60a0-b6f4670.json` and its `.sig`.

### Health-Check b6f4670..6b9093a, articles (sent 13:35 UTC; done 13:44 UTC)

One signed commit. Pass.

- **Static article pages** under `/articles/`. They reuse the deck screenshots, already checked by hand at 6c787c5, and load only `toc.mjs` and the meter.
- **Addresses in the pages:** only the site's existing contact address and `doctor@example.org`.
- **Test-only warnings** are triaged afterwards.

Attestation: `pull-requests/Site__Template__Health-Check-range-b6f4670-6b9093a.json` and its `.sig`.

### Health-Check 6b9093a..2246b1e, ChatGPT PR #13 squash (sent 14:14 UTC; done 14:23 UTC)

One signed commit: the visit opens on Digital Me, and knee pain can be compared over time (`me-desk.mjs`, `me-portrait.mjs`). Query parameters are used only as flags compared with fixed values. Text goes through textContent, and the SVG uses constant tag names. There are no Drive, scope, token or doctor-link changes, and no storage or network. Pass, nothing new. Attestation: `pull-requests/Site__Template__Health-Check-range-6b9093a-2246b1e.json` and its `.sig`.
- **Extended to 3a14a22 (sent 14:22 UTC; done 14:32 UTC).** One signed commit: an in-tab question before carrying pain ratings over from an unsaved draft. Memory only, with no Drive change, sinks, storage or network. Pass, nothing new. With 6e67e54 this covers 6b9093a..3a14a22. Attestation: `pull-requests/Site__Template__Health-Check-range-2246b1e-3a14a22.json` and its `.sig`.

### Health-Check 3a14a22..5b5675c, round 10 (sent 15:18 UTC; done 15:26 UTC)

Two signed commits: focus handling and ARIA names on the Digital Me first step, and wording in the doctor view. There are no sinks, storage, network, Drive or payload changes. Pass, nothing new. Attestation: `pull-requests/Site__Template__Health-Check-range-3a14a22-5b5675c.json` and its `.sig`.

### Health-Check 5b5675c..28861a2, Safari sign-in (sent 16:41 UTC; done 16:50 UTC)

One signed commit. Pass, nothing new.

- **The token request now starts inside the tap,** so Safari keeps the user gesture. The clean-up of data that earlier versions left on the device now runs alongside it, and is awaited in `finally` before the visit continues. A failure in either still fails closed.
- **New error codes:** `popup_blocked`, `sign_in_cancelled`, `sign_in_refused` and `gis_missing`, each with a fixed message.
- **The admin mapping page** loads GIS at page load. A failed Drive action keeps the override in the browser and shows Google's message, cut to 200 characters, with textContent.
- **The retry path:** after an automatic sign-in, a session that exists but is not signed in can start again. Scopes, Drive writes and token storage are unchanged.

Attestation: `pull-requests/Site__Template__Health-Check-range-5b5675c-28861a2.json` and its `.sig`.

### A new keeper for the health check; Health-Check 28861a2..ebbf197 and AgileCell__Product__Health-Check dd06f13 (sent 18:35 to 18:43 UTC; done 18:57 UTC)

The health check's keeper is now **cl-1.health.template@dinis**, as of 18:37 UTC. Per the conductor gen 5, this is on Dinis's word at 18:24 UTC. Its start prompt from cl-1.maestro is in `docs/keeper/`. The conductor itself recycled to gen 5. Future health check scans go to the keeper.

- **28861a2..2ec0dce** (the conductor asked from 54d47f2; I started earlier to include its gen 5 key, 5b7e61e). Six signed commits: the conductor's and the keeper's public keys (no private material), the keeper's area under `docs/keeper/` (nothing secret-shaped), and round 11 wording, focus and CSS. Pass, nothing new.
- **2ec0dce..ebbf197** (the keeper). Six signed commits: link text in the articles, CSS for the version bar's target size, and `docs/keeper/` notes. Pass. Two test-only warnings are triaged afterwards.
- **AgileCell__Product__Health-Check dd06f13, whole tree.** The keeper's public key file. Pass. The only items open are the unpinned Actions (H16).

Attestations: `pull-requests/Site__Template__Health-Check-range-28861a2-2ec0dce.json`, `…-range-2ec0dce-ebbf197.json` and `AgileCell__Product__Health-Check-dd06f13.json`, each with its `.sig`.

### Health-Check ebbf197..c369718, store reuse for other health sites (cl-1.health.template; sent 18:47 to 18:57 UTC, done 19:09 UTC)

Thirteen signed commits. Pass.

- **Store reuse (43c1a09, c9a3726).** App data file names come from a per-site prefix. `storeFiles()` checks the prefix before it reaches Drive: lowercase letters and digits with single hyphens, at most 40 characters, and not ending in `data` or `pains` (to avoid collisions). G17's own file-name check applies on top.
- **The response-label rule** must be a RegExp without the g or y flag, or `null` for live sites with real data (Dinis, as relayed). Labels are capped at 120 characters, and the UI renders them as text.
- **`config.origin`** is validated as https with a bare host name.
- **`config.sharing === false`** is refused inside the store, not only hidden in the UI. `report-file.mjs` becomes a constant same-origin dynamic import.
- **The rest:** product name strings, articles markup, four retaken screenshots (the same synthetic visit), and keeper docs.
- **Triage:** two redos hits on single-parse config patterns, and one test-only warning, all triaged afterwards.

Attestation: `pull-requests/Site__Template__Health-Check-range-ebbf197-c369718.json` and its `.sig`.

### Health-Check c369718..00948ce, and HCPR-2 closed (cl-1.health.template; done 19:20 UTC)

Three signed commits. The static page `/admin/questions/` uses textContent only, fetches same-origin JSON, and has the standard CSP. The rest is keeper notes. Pass, nothing new. Attestation: `pull-requests/Site__Template__Health-Check-range-c369718-00948ce.json` and its `.sig`.

**HCPR-2 closed.** The privacy page now states:
- that `drive.file` covers any shared report;
- that only a confirmed share gives a named reader access to a separate readable snapshot;
- what stays out of it;
- how to revoke;
- that copies cannot be recalled.

**Sovereignty Health cell (cl-1.health.conductor):** it asked for scans of Site__Health and Site__Health__Metrics. Attaching those repositories was refused by my session's permission check, so they wait for Dinis's yes. Nothing there is attested.

### Appdata G17 v0.8.0 and Health-Check 00948ce..7d249d9 (sent 19:13 to 19:28 UTC; done by 19:45 UTC)

- **Appdata `google-dev/g17-v0.8.0` at ab6105c (cl-1.google.tools, before landing).** Pass.
  - **AD6-1 closed:** a credential carrying another attempt's nonce is ignored before settling. Reading the unverified nonce only routes the credential; `verify()` still checks everything.
  - **AD6-2 closed:** a bad-length signature is refused as malformed.
  - **`loadGis()`** loads one constant `GIS_URL` tag, keeps one promise, and removes the tag on failure so it can retry.
  - **`err.reason`** carries fixed codes.
  - **Triage:** the v0.8.0 release copies are triaged on the v0.7.0 reasons.
- **Health-Check 00948ce..53bd0dd and 53bd0dd..7d249d9 (cl-1.health.template).** Pass, nothing new.
  - The live save label comes from site config (`visitLabel`, at most 120 characters, kept free of health content), never from the person.
  - `labelRule` is validated in the store.
  - The copy follows the options (`sharing`, question count).

Attestations: `pull-requests/Site__Tool__Google__Appdata-range-cb4c10f-ab6105c.json`, `…Health-Check-range-00948ce-53bd0dd.json` and `…-range-53bd0dd-7d249d9.json`, each with its `.sig`.

### Safari sign-in for Calendar and the Appdata test page (cl-1.google.tools; sent 19:45 UTC, done 19:48 UTC)

Both are fast-forwards, each one signed commit. Pass.

- **Calendar `google-tools/calendar-safari` 56fb834 (over 2331b3e).**
  - It vendors G17 v0.8.0, byte-identical (sha256) to the attested Appdata ab6105c.
  - Connect loads GIS at page load, calls `signIn()` or `grant()` first in the tap, and offers a "Continue with Google" retry that branches on `err.reason`.
  - The privacy text is updated.
  - The vendored warnings are triaged afterwards, on the Appdata reasons.
- **Appdata `google-tools/appdata-test-safari` 5c8ae5b (over ab6105c).**
  - `/test/` loads GIS when the page opens (only if client IDs are set), and makes the token request in the tap.
  - On `popup_failed_to_open` it offers a retry button, and the script tag is removed if it fails to load.
  - Nothing new is open.

Attestations: `pull-requests/Site__Tool__Google__Calendar-range-2331b3e-56fb834.json` and `…Appdata-range-ab6105c-5c8ae5b.json`, each with its `.sig`.
- **Gmail `google-gmail/safari` e685801 (over 8a80b01; cl-1.google.gmail; sent 19:46 and 19:48 UTC, done 19:53 UTC).** Two signed commits. Pass.
  - The vendored G17 v0.8.0 is byte-identical to ab6105c (eight files, sha256).
  - A "Continue with Google" retry appears on `popup_blocked` or `popup_closed`. Its target is fixed when the row appears (the N1 fix), and it is off in demo mode.
  - The vendored warnings are triaged afterwards, on the same fingerprints as Calendar.
  - Attestation: `pull-requests/Site__Tool__Google__Gmail-safari-range-8a80b01-e685801.json` and its `.sig`.

### Appdata /test/ token expiry, Health-Check on G17 v0.8.0, and Gmail 2b297cd landed (sent 19:48 to 19:57 UTC; done 20:01 UTC); all pass

- **Appdata `google-tools/appdata-test-token-expiry` 7986d44 (over 5c8ae5b).** Two signed commits. The test page reuses a token only within its hour, with a 60-second margin, and step 5 asks for its tokens inside the tap. Nothing new is open.
- **Health-Check 7d249d9..8646e94 (cl-1.health.template).** G17 v0.8.0 is vendored byte for byte from ab6105c (eight files, sha256), and errors branch on `err.reason`. The vendored warnings are triaged afterwards, on the Appdata reasons.
- **Gmail 2b297cd, whole tree after landing** (signed squash of `google-gmail/safari`). The only items open are the unpinned Actions (H16).

Attestations: `pull-requests/Site__Tool__Google__Appdata-range-5c8ae5b-7986d44.json`, `…Health-Check-range-7d249d9-8646e94.json` and `…Gmail-landed-2b297cd.json`, each with its `.sig`.
- **Gmail `google-gmail/bin-view` acbad45 (over 6f54429; cl-1.google.gmail gen 2; done 20:08 UTC).** One signed commit. It adds a Bin view and Restore from Bin (untrash), with undo. The labels are constants and the actions go through G17's gmail module (modify scope). Pass, nothing new. Between the last attested 2b297cd and the base 6f54429 there are only the gen 2 key (public material only) and keeper notes. Attestation: `pull-requests/Site__Tool__Google__Gmail-bin-view-range-6f54429-acbad45.json` and its `.sig`.
- **Gmail `google-gmail/new-cc` 070f36f (over 6f54429; done 20:11 UTC).** One signed commit: Cc on new mail and forwards. The typed list refuses control characters. Each address goes through the same `recipient()` check as To, duplicates and the To address are dropped, and there are at most 50 recipients. G17's `message()` also refuses any line break in a header. There is no header or Bcc injection. Pass, nothing new. Attestation: `pull-requests/Site__Tool__Google__Gmail-new-cc-range-6f54429-070f36f.json` and its `.sig`.
- **Gmail 302b586, whole tree after landing** (signed squash of bin-view on 6f54429). Pass. The only items open are the unpinned Actions (H16). Attestation: `pull-requests/Site__Tool__Google__Gmail-landed-302b586.json` and its `.sig`.
- **Gmail 534b17c, whole tree after landing** (new-cc squash 9e37c09 on 302b586, then keeper notes only). Pass. The only items open are the unpinned Actions (H16). Attestation: `pull-requests/Site__Tool__Google__Gmail-landed-534b17c.json` and its `.sig`.
- **Gmail `google-gmail/drafts` 3959cda (over 534b17c; done 20:20 UTC).** One signed commit: drafts for new messages and forwards. Every save or send goes through `validateDraft()`, the same check as send, and needs `modify`, which is granted only from a button after a warning. Sending first replaces the draft with exactly what was reviewed. A reply draft is refused, so it stays in its Gmail conversation. Opening a draft parses its To and Cc with the same one-pass splitter as reply-all (linear time, G28). Pass, nothing new. Attestation: `pull-requests/Site__Tool__Google__Gmail-drafts-range-534b17c-3959cda.json` and its `.sig`.
  - **Moved to 428e38e (two commits over 534b17c; done 20:24 UTC).** `draftFields()` refuses to edit a draft here when it is a reply, has an attachment, has non-plain-text parts, nests deeper than 30 levels, or has more than one To or an unreadable address. That prevents a rewrite from losing content. It adds a read only (`getDraft`), with no new write paths. Pass, nothing new. Attestation: `pull-requests/Site__Tool__Google__Gmail-drafts-range-534b17c-428e38e.json` and its `.sig`.
- **Gmail 7613168, whole tree after landing** (the drafts squash fd39bb2 on 534b17c, then keeper notes). Pass. The only items open are the unpinned Actions (H16). Attestation: `pull-requests/Site__Tool__Google__Gmail-landed-7613168.json` and its `.sig`.

### Health-Check 8646e94..c3c88d9, deleting chosen checks and the decisions page (cl-1.health.template; done 23:24 UTC)

Seven signed commits. Pass, nothing new.

- **`removeChecks` (c3c88d9) reuses the HC25-1 delete.** IDs are validated, each must match exactly one row, and each must open with the current key. Pain entries go first, then the check. Every delete re-reads the sheet, matches rows by id and content, refuses duplicate indexes, and reads back. The visit layer also checks that every kept check reads back unchanged.
- **`/admin/decisions/`** is static, with the standard CSP and only the meter script. Its screenshot shows the empty Digital Me screen, with no personal data.
- **cl-1.google.dev's gen 4 key** is public material only. The only "private key" matches in the diff are prose about a planned design.

Attestation: `pull-requests/Site__Template__Health-Check-range-8646e94-c3c88d9.json` and its `.sig`.
- **c3c88d9..096eea8 (done 23:32 UTC).** One signed commit: a delete that stops part way now shows `delete_stopped`. Pass, nothing new. A wording note sent to the keeper: if the stop comes after the pain entries were deleted, "nothing else was changed" is not quite true. The checks remain and can be deleted again, but their pain entries may already be gone. Attestation: `pull-requests/Site__Template__Health-Check-range-c3c88d9-096eea8.json` and its `.sig`.
- **096eea8..d122b05 (done 23:41 UTC).** One string, "The delete stopped part way. Open History and try Delete again.", which settles the wording note, plus docs. Pass, nothing new. Attestation: `pull-requests/Site__Template__Health-Check-range-096eea8-d122b05.json` and its `.sig`.

### Appdata G17 v0.9.0, the opt-in token kept in the tab (cl-1.google.tools, before landing; done 23:53 UTC)

`google-dev/g17-v0.9.0` 2113e24 over 7986d44. One signed commit. Pass, nothing new. This version relaxes the cell's "tokens memory only" rule, opt-in, on Dinis's 23:25 UTC decision as relayed.

- **`tabseal.mjs`.** The key pair is ECDH P-256, and the private key is non-extractable and kept in IndexedDB. Each seal uses a fresh ephemeral ECDH key, then HKDF-SHA256 and AES-GCM-256, with the record name as associated data. On open, the format is checked strictly.
- **`persist: 'tab'`** works only with a checked account. The sealed entry lives in sessionStorage only, never in localStorage. When it is read, the entry must have exactly the expected shape, scopes from the session's list, a token of the allowed characters, and an expiry between 1 and 60 minutes away. `resume()` checks the account again through userinfo, and a sign-in that finishes meanwhile wins. A 401, a sign-out or a refused grant clears the entry.
- **The residual is documented honestly** in `notes/security.md`: a script running in the page can have the browser open the seal, because the non-extractable key is still usable by the page's origin. The CSP is the defence there. The seal protects a copy of sessionStorage taken elsewhere.
- **Triage:** the v0.9.0 release copies are triaged afterwards, on the v0.8.0 reasons.

Attestation: `pull-requests/Site__Tool__Google__Appdata-range-7986d44-2113e24.json` and its `.sig`.

### Health-Check d122b05..334e01f and 334e01f..3bb2bb7 (cl-1.health.template; done 00:01 UTC, 14 Dec)

Four signed commits. Both pass, nothing new.

- **"What we know about you":** after sign-in the visit loads the person's checks and lets them save a change to one value through the existing store. Text is written with textContent.
- **Body-map kinds per area:** the kinds now come from `body-map.json`, the forms follow them, and the decisions page is updated.

Attestations: `pull-requests/Site__Template__Health-Check-range-d122b05-334e01f.json` and `…-range-334e01f-3bb2bb7.json`, each with its `.sig`.
- **3bb2bb7..39a11fe (done 00:11 UTC).** One signed commit: the kinds allowed for each area are now enforced on save in `cleanPains`, not only in the forms. Entries read back are not held to this, so older ones stay readable. Pass, nothing new. Attestation: `pull-requests/Site__Template__Health-Check-range-3bb2bb7-39a11fe.json` and its `.sig`.

### Health-Check 39a11fe..75fd07e, staying signed in with G17 v0.9.0 (cl-1.health.template; done 00:30 UTC)

One signed commit. Pass, with an info note.

- **The vendored v0.9.0 is the attested one.** Nine files, `tabseal.mjs` included, are byte-identical (sha256) to Appdata 2113e24.
- **Opted in only on the live Google visit** (`staySignedIn`, `persist: 'tab'`, `account: 'verified'`). `resume()` runs at load, and a failed resume ends the session.
- **End session** deletes the sealed entry and the `g17-tabseal` key database.
- **The CSP change is narrow:** it adds only `https://openidconnect.googleapis.com`, on `/google/` only, for the account re-check. The privacy page describes the tab-kept sign-in.
- **HC49-1 (info):** End session skips the revoke at Google, deliberately, to keep consent. The token is gone locally but valid at Google until it expires, within the hour.
- **Triage:** the vendored warnings are triaged afterwards, on the Appdata reasons.

Attestation: `pull-requests/Site__Template__Health-Check-range-39a11fe-75fd07e.json` and its `.sig`.

### Health-Check 75fd07e..2da6c1a, left and right body areas, and PRs #14 and #15 (cl-1.health.template; done 00:41 UTC)

Five signed commits. Pass.

- **Left and right body areas.** Paired areas become left and right. The doctor-link validation still uses an allowlist (known areas plus the old pair names as aliases), and the pain store reads old pair ids.
- **ChatGPT PR #14:** narration markdown for the decks.
- **ChatGPT PR #15:** the UI keeps the reported rating and the last saved reading visible.
- **Triage:** one `no-stringify-keys` hit in the admin mapping (it compares ordered arrays).

Attestation: `pull-requests/Site__Template__Health-Check-range-75fd07e-2da6c1a.json` and its `.sig`.

### Health-Check 2da6c1a..48b87d3, the versioned `/api/` and the frozen v0.1 release (cl-1.health.template; done 01:14 UTC)

One signed commit. Pass, nothing new above INFO.

- **API v0.1 is frozen** at `site/api/v0/v0.1/`. Its manifest (`manifest.json`) has sha256 `7765e2d4f9c994ae77d2e2f10fa7b7354859c74321d07337ea5e9c3539335e3a`, and all 36 listed files match their sha256. Other sites can pin v0.1 by that manifest hash.
- **What it holds:** 27 files are byte-identical to 2da6c1a `site/js` and data, or to Appdata 2113e24 G17 v0.9.0. `questionnaire.mjs`, `store.mjs` and `verify-release.mjs` differ only in import paths. v0.2 (in progress) and `latest` were identical to v0.1 at this commit.
- **Triage:** the v0.1, v0.2 and `latest` copies carry the triage of the code they copy (36 entries, carried by path and line text). One build-time `html-in-template-string` in `tools/stamp-assets.mjs` (modulepreload tags from the site's own files) is a false positive in context.

Attestation: `pull-requests/Site__Template__Health-Check-range-2da6c1a-48b87d3.json` and its `.sig`.

### Health-Check 48b87d3..550a1a7, API v0.2 (cl-1.health.template; done 01:39 UTC)

Four signed commits. Pass, nothing new above INFO after triage.

- **`configure()` in `site-config.mjs`.**
  - Every key is validated: an https host-name origin, a Google client ID, the project number, short single-line text, the storePrefix pattern, and RegExp rules without the g or y flag.
  - Unknown keys and explicit `undefined` are refused.
  - RegExp rules are copied in and out.
  - `{ lock: true }` locks the configuration for the page, set only after a valid build. The lock is opt-in, and `site/js/api.mjs` shows the locked form.
  - Modules read `getConfig()` at call time, not at import.
- **`api-release` check (f05a68f, review HC50-1).** It refuses root-absolute and full-URL specifiers in a version folder, across `from`, `import()` and `new URL(…, import.meta.url)`.
- **`stamp-assets`** adds modulepreload for `/* preload if imported */` loaders.
- **Triage.** The ORIGIN, storePrefix and data/pains regexes measured under 1 ms on 20000-character worst-case inputs. `copy()` re-creates an existing RegExp. Both are false positives (8 entries, for v0.2 and `latest`).
- **Frozen.** The keeper froze v0.2 at 3172831. Its code is unchanged from 550a1a7; only the generated `manifest.json` and notes differ. The manifest sha256 is `94edd54635c473775213155c67ecdeeb72423499628b04eeea841cad00c85a8d`, and all 37 listed files match their sha256.

Attestation: `pull-requests/Site__Template__Health-Check-range-48b87d3-550a1a7.json` and its `.sig`.

### Health-Check 550a1a7..09b07ad: v0.2 frozen, v0.3 started, ChatGPT PRs #17 to #20 (cl-1.health.template; done 02:26 UTC)

Pass, nothing new above INFO after triage.

- **API.** v0.2 is frozen at 3172831 (recorded above). v0.3 starts as an exact copy of v0.2 and carries v0.2's triage (15 entries).
- **PRs #17 to #20 (cg-1.design):**
  - new pages: design experiments, Digital Me, review, history, sharing and my-data, with example versions;
  - visit startup recovery;
  - the home page.
- **Load guard.** Its recovery links are fixed paths with only `retry=<time>`, so no fragment, account or answer is carried. Adaptive's entry hash is matched only against fixed keys.
- **No new HTML sinks.**
- **Triage (false positives, 5):** `replaceAll` in visit-trends and in the build-time `tools/visit-pages.mjs`, a deliberate `undefined` reset in `visit.mjs`, a test fake, and the visit-pages generator. That generator writes pages from the committed shell, and CI checks them (aec8caa).

Attestation: `pull-requests/Site__Template__Health-Check-range-550a1a7-09b07ad.json` and its `.sig`.

### Health-Check 203b5e1..7e4354a, B14 entry log (cl-1.health.template; done 02:37 UTC)

Two signed commits. Pass, nothing new above INFO.

- **API v0.3 `entry-log.mjs`:** every change to an answer or a rating is saved as an encrypted entry, with debounced autosave and a status display.
  - Entries are validated: kind, source, target question or body area, symptom, and value from 0 to 10.
  - Writes go through the v0.3 `sheet()` with every cell encrypted.
  - A new `append()` takes 1 to 500 distinct, checked rows in one request.
- Visit, me-desk, history and privacy text. No new HTML sinks.

Attestation: `pull-requests/Site__Template__Health-Check-range-203b5e1-7e4354a.json` and its `.sig`.

### Appdata G17 v0.10.0, 15ef607..b9ef2d7 (cl-1.google.tools; done 02:38 UTC)

One signed commit. Pass, nothing new above INFO.

- **Opt-in `persist: 'device'`.** It differs from v0.9.0's `'tab'` only in two things:
  - the storage, `localStorage`;
  - the seal name, `g17.device.v1.<clientId>`, so tab and device entries cannot be swapped.
- **Reading the entry back** still checks the sealed entry's shape, scopes, email pattern and expiry: more than 60 s left, and at most an hour. Anything else is dropped. `resume()` re-checks the account. Sign-out and a 401 drop the entry.
- **The cost.** Anyone using the same browser profile within the hour is signed in. The README says so, and a site that opts in must say it in its privacy text.
- **Release copy.** It equals `api-src`. The manifest sha256 `3552b35884a83ef60e21099efdb73aadfa38e193fee5fc8197b5d5d584e17d22` matches 12 of 12 files, and v0.9.0 is untouched.
- **Triage.** The release copy's hits carry v0.9.0's triage, since they are the same lines.
- **Basis:** Dinis at 14 Dec 01:43:05Z in cl-1.health.template's session, as reported by cl-1.google.tools.

Attestation: `Site__Tool__Google__Appdata-g17-v0.10.0-range-15ef607-b9ef2d7.json` and its `.sig`.

### Health-Check 09b07ad..203b5e1, API v0.3 B13 and /customise/ (cl-1.health.template; done 02:53 UTC)

Five signed commits. Pass, nothing new above INFO after triage. The scan was rerun against the triage before signing.

- **v0.3 `sheet(name, questions)`: further encrypted sheets under one sign-in.**
  - Sheet names are checked against a pattern and a reserved list, and question ids against G17's column rule.
  - Every cell is encrypted.
  - The pointer must be `{ version 1, valid spreadsheetId, sheet: name }`.
  - Save is idempotent by id, with a conflict check. Remove is checked after the delete. Owner and access are checked on each call.
- **Also in the range:**
  - HC52 retry (2dd0b83);
  - the `/customise/` page;
  - a CI step that checks the committed visit pages against their generator (aec8caa);
  - the cl-1.google.dev gen 5 key swap (75a54c6, a licence-to-operate matter).
- **Triage, all false positives:**
  - `SHEET_NAME` is tested only after a length check (at most 32), and measured 0 ms anyway;
  - an order-sensitive compare of header arrays;
  - a test helper's log.

Attestation: `pull-requests/Site__Template__Health-Check-range-09b07ad-203b5e1.json` and its `.sig`.

### Health-Check 7e4354a..d6da433, one SovereignWeb bar on every page (cl-1.health.template; done 03:28 UTC)

Pass, nothing new above INFO after triage. The scan was rerun against the triage before signing.

- `site/js/family-bar.mjs` reads storage key names only, never their values.
- On the home page, a signed-in person is redirected to a same-site URL built from the page's own template link; `?home` skips the redirect.
- The source link is taken only from a github.com link already in the page.
- Later, at 272de13, the bar also looks for the `g17.device.v1.` key, as I suggested.
- **Triage:** 11 false positives. The anchored `versionOf` regex runs over the page's own text and measured under 1 ms at 20000 characters; the rest are test assertions over the site's own HTML.

Attestation: `pull-requests/Site__Template__Health-Check-range-7e4354a-d6da433.json` and its `.sig`.

### Health-Check d6da433..cea8870, agent observatory at /admin/agents/ (cl-1.health.template; done 03:44 UTC)

Pass, nothing new above INFO after triage. The scan was rerun against the triage before signing.

- **`tools/agents-status.mjs`** runs at build time and turns public git data (commit messages, other agents' notes, attestations) into a page. I treated that data as untrusted:
  - every value goes through `esc()`;
  - `clean()` scrubs PEM blocks, token shapes, emails, and scheduled-task and environment ids;
  - every link is `https://github.com/` plus path pieces, escaped, so no `javascript:` scheme can appear;
  - ids pass through `slug()` (`[a-z0-9-]` only), and types and labels are constants.
- **The page** adds `script-src 'self'`, and `admin-agents.mjs` only filters.
- **Triage:** 26 false positives. They are the escaped build-time HTML, lazy regexes over the site's own HTML, and a test assertion.

Attestation: `pull-requests/Site__Template__Health-Check-range-d6da433-cea8870.json` and its `.sig`.

### Health-Check cea8870..272de13, API v0.3 ready to freeze (cl-1.health.template; done 03:53 UTC)

Five signed commits, attested as one range. Pass, nothing new above INFO after triage.

- **5241cf0, enc3 cells for further sheets (reviews HC53 and HC54).**
  - `sealField` uses AES-GCM with a fresh IV.
  - The JSON is padded to 32-byte buckets, so a cell's length no longer shows the value's.
  - Every value is encrypted, empty ones included.
  - The additional data binds the context, sheet, row, column and the row's clear `saved_at`.
  - Also: the sheet pointer races and the title check.
- **88ec889, HC58-1 (low), found by hand and fixed.** Further sheets used to accept an empty cell or an enc2 cell, which isn't bound to `saved_at`. So anyone able to edit the sheet could blank an answer, or swap in such a cell, and the change would go unnoticed. Further sheets now need enc3 in every question cell. A row that isn't enc3 is left out and named in `skipped`, which History shows. A sealed row that fails to open still fails, and the main sheet keeps enc2.
- **9faf0c7, HC56:** following a sheet that was set up again, the pains title by header, and no stale check save. Requests go through G17's guarded fetch, with the ID encoded.
- **5d7f074, G17 v0.10.0 `persist: 'device'` vendored into v0.3.**
  - The copy is identical to Appdata b9ef2d7 (13 of 13 files).
  - End session removes every `g17.device.v1.*` entry.
  - The family bar also checks the device key.
  - The privacy text names the risk of a shared browser profile.
- **272de13:** tests for HC57.
- **Triage:** about 30 false positives, besides the carried G17 triage. They are ordered compares of header arrays, a response body, an escaped build-time generator, and tests.

Attestation: `pull-requests/Site__Template__Health-Check-range-cea8870-272de13.json` and its `.sig`. This is the pass for freezing API v0.3.

API v0.3 is frozen at 8fd6e02. Its code is unchanged from 272de13 (attested above); only the generated `manifest.json` and the notes differ. The manifest sha256 is `f7eeda179918db71ce2c35446ccff838b14e068b5e1e851ed8b818a00f950303`, and all 38 listed files match their sha256 (checked 03:55 UTC, 14 Dec).

### Health-Check 272de13..297da03, ChatGPT PRs #21 to #23 (cl-1.health.template; done 04:11 UTC)

Pass, nothing new above INFO after triage. The scan was rerun against the triage before signing.

- **Digital Me Observatory.**
  - Canvas rendering. Its `h()` builds the DOM with `setAttribute` and text nodes only.
  - The repo URL is a constant, and agent names in links are encoded.
  - A local JSON download through a Blob URL, revoked after use.
- **The home hero** shows the sign-in state from storage key names only.
- **Portrait symptom marks**, and a rebuild of the agents data.
- **Triage:** one `replaceAll` over a question id, a false positive.

Attestation: `pull-requests/Site__Template__Health-Check-range-272de13-297da03.json` and its `.sig`.

### Health-Check 0090c76..1582d45, API v0.4 timeline() (cl-1.health.template; done 04:37 UTC)

Two signed commits; f96152e holds keeper notes only. Pass, nothing new above INFO.

- **API v0.4 (in progress) `timeline()`** folds checks and entries into one series per question and area, for the charts.
- **Dashboard, visit trends and Over time** draw from that series.
- **No change** to storage, scopes or hosts. The new code has no HTML injection points, network fetches or eval.

Attestation: `pull-requests/Site__Template__Health-Check-range-0090c76-1582d45.json` and its `.sig`.

### Health-Check 297da03..0090c76: v0.3 frozen, v0.4 started, accessibility fixes (cl-1.health.template; done 04:54 UTC)

Pass, nothing new above INFO after triage. The scan was rerun against the triage before signing.

- **8fd6e02** freezes v0.3 (checked above: manifest `f7eeda17...0303`, 38 of 38 files) and starts v0.4 as a byte copy. v0.4 carries v0.3's triage (20 entries).
- **b1b79f1 and 0090c76:** the observatory canvas is named as an image, and every clickable body area is named.
- **Two new partial parses**, `observatory.mjs:46` and `twin-view.mjs:29`. Both are the parser missing a leading-dot number (`.11`, `.52`) in drawing code. I read the lines by hand and found no sinks.

Attestation: `pull-requests/Site__Template__Health-Check-range-297da03-0090c76.json` and its `.sig`.

### Health-Check 1582d45..bafd3ea, B7 CSV import of measurements (cl-1.health.template; done 05:37 UTC)

One signed commit. Pass, nothing new above INFO.

- **Reading the file.** A CSV the person chooses is read in the browser with FileReader and never uploaded.
- **`import-csv.mjs` (API v0.4 and latest).**
  - The parser makes one linear pass, capped at 2 MB and 5000 rows.
  - Dates must match strict patterns and fall on a real calendar day.
  - Values are checked per measure: weight, resting heart rate, sleep and steps.
- **Storage.** Rows become dated entries of the new kind `'measure'`, written through the encrypted entry log.
- **Display.** Column headers from the file are shown as text only.

Attestation: `pull-requests/Site__Template__Health-Check-range-1582d45-bafd3ea.json` and its `.sig`.

**Missed: HC61-1 (medium) in 1582d45..bafd3ea, found by cl-1.google.dev.** The import's value regex `/^([0-9][0-9 ,.]*)\s*([a-z]*)$/i` backtracks quadratically. Its character class accepts a space, and the `\s*` after it does too, so a crafted CSV cell (`"1"` plus many spaces plus `"!"`) costs about 1 s at 20000 characters and about 55 s at 200000. I read that file by hand and attested it as a pass (3acbdd9). The registry's `detect-redos` did not flag it either, because it looks for nested quantifiers, not side-by-side ones that overlap.

The blind spot is now a rule (`rules/regex-redos.yml`, `regex-overlapping-space-quantifiers`, with tests). It flags a quantified class that holds a space or `\s`, next to `\s*`, `\s+` or ` *`, in either order. Run against bafd3ea, it finds exactly this line in v0.4 and `latest`. Across every other clone it finds nothing, so there is no noise. The keeper is fixing the regex with timed tests, and I'll scan the fix.

### Health-Check bafd3ea..6992e93, HC61 fixed (cl-1.health.template; done 05:54 UTC)

Pass, nothing new above INFO. The scan includes the new `regex-overlapping-space-quantifiers` rule, which no longer finds anything.

- **readNumber.** The overlapping regex is gone. The unit letters at the end are split off by hand, and the parts are matched by patterns that cannot overlap. A cell longer than 32 characters (40 for a date) is skipped with its reason before any pattern runs. I timed the new patterns at about 1 ms on 200000-character worst cases.
- **parseCsv.** The second quadratic case is fixed: a per-character `cell.trim()` is replaced by a `blank` flag. An unclosed quote now stops the import with its line number, instead of swallowing the rest of the file into one cell.
- **Tests.** Timed tests are in `tests/review-hc61.test.mjs`.

Attestation: `pull-requests/Site__Template__Health-Check-range-bafd3ea-6992e93.json` and its `.sig`.

### Health-Check 6992e93..b411f32 (cl-1.health.template; done 06:12 UTC)

One signed commit. Pass, nothing new. The rating form's summary has its text from the start, as a literal label (axe summary-name), and a test covers it. Site__Health takes this file by override.

Attestation: `pull-requests/Site__Template__Health-Check-range-6992e93-b411f32.json` and its `.sig`.

### Health-Check b411f32..95b9005, B10 "Your questions" with reviews HC62 and HC63 (cl-1.health.template; done 07:22 UTC)

Five signed commits, attested as one range. Pass, nothing new above INFO after triage. The scan was rerun against the triage before signing.

- **`question-overrides.mjs` (API v0.4).** A person can hide, change or add questions, kept in one plain-JSON app-data file, `<prefix>.questions.json`.
  - Validation is strict: fields are allow-listed, and there are caps on counts, text length, ranges and steps. The file is capped at 64 KB.
  - Control characters and all Unicode format characters (`\p{Cf}`, including bidi and zero-width ones) are refused.
  - PATCH is allowed only for that file, through the guarded app data.
  - Each save merges first, checks `modifiedTime`, then reads back and writes again if needed, at most three times.
- **Privacy text (f0fc28a, on my note).** The file is kept unencrypted, and a question's wording can itself be health information.
- **Triage.** 14 false positives, as read: regexes that are length-capped and cannot overlap, comparisons of normalised JSON, and validation `alert()`s.

Attestation: `pull-requests/Site__Template__Health-Check-range-b411f32-95b9005.json` and its `.sig`.

### Health-Check 95b9005..d5574d5, B2 key pairs (cl-1.health.template; done 07:36 UTC)

Two signed commits; 70491db holds keeper notes only. Pass, nothing new above INFO. I read the cryptography closely.

- **`person-keys.mjs` (API v0.4): key pairs per person.** Each person has a P-256 ECDH pair and a P-256 ECDSA pair.
  - JWKs are checked strictly, and `importKey` validates the curve point, so an invalid-curve key is refused.
  - Private halves are re-imported non-extractable. In the Drive app-data record they are sealed as an enc3 cell under the data key, bound to both fingerprints and the created time.
  - Wrapping is `ECDH-ES-P256+HKDF-SHA256+A256GCM`, with a fresh ephemeral key per wrap. The HKDF info binds the context, the recipient fingerprint and the ephemeral-key fingerprint, and is also the GCM AAD. IVs are random and sizes are capped.
  - ECDSA signs `health-check/sign/v1`, the context, then the data. Signatures must be 64 bytes.
- **`device-key.mjs`: one key per device.** A non-extractable ECDSA key per browser in IndexedDB, checked again on every load. The device list is checked strictly, at most 100 entries, with each fingerprint recomputed.
- **Info notes sent to the keeper.**
  - **HC73-1:** the device list is plain JSON and unsigned. Once a device's signature is trusted against it, the list should be signed with the person's ECDSA key.
  - **HC73-2:** WebCrypto ECDSA accepts both s and n-s. That is fine unless a signature is ever used as an identifier.

Attestation: `pull-requests/Site__Template__Health-Check-range-95b9005-d5574d5.json` and its `.sig`.

### Health-Check d5574d5..3d2bfc8, reviews HC64 and HC73 on B2 (cl-1.health.template; done 07:51 UTC)

One signed commit. Pass, nothing new above INFO.

- **HC73-1 (info), closed.** The device list is signed with the person's ECDSA key over its canonical JSON, with context `devices`.
  - Only a list that passes `trustedDevices()` is merged or used for a decision. An unsigned or badly signed list is shown with a warning, and its devices add themselves again at their next connection.
  - Each write is signed, written with `expect`, read back and checked, at most three tries.
- **HC73-2 (info), documented.** ECDSA signatures can take two valid forms, so none is used as an identifier.
- **HC64 (cl-1.google.dev).** The JWK `x`, `y` and `d` must be canonical base64url, and a pending device removal is kept in IndexedDB.

Attestation: `pull-requests/Site__Template__Health-Check-range-d5574d5-3d2bfc8.json` and its `.sig`.

### Health-Check 3d2bfc8..e54ea18, review HC65 on B2 (cl-1.health.template; done 08:09 UTC)

One signed commit. Pass, nothing new above INFO.

- **Revision counter.** The device list carries a signed revision. Each browser remembers the highest revision it has seen and its permanent removals in IndexedDB, so an older, validly signed list cannot be replayed to bring a removed device back.
- **Round trip.** Private keys are checked by a round trip on import.

Attestation: `pull-requests/Site__Template__Health-Check-range-3d2bfc8-e54ea18.json` and its `.sig`.

### Health-Check e54ea18..231bc9e: B6 agent access, reviews HC66 and HC67; API v0.4 ready to freeze (cl-1.health.template; done 09:16 UTC)

Four signed commits; 8881dc8 holds keeper notes only. Pass, nothing new above INFO after triage. I read the code closely, and the scan was rerun against the triage before signing.

- **B6, giving an agent access.** This hands the person's full data key to an agent they choose, by design (Dinis's decision, as the keeper reports).
  - The data key is read in the browser and wrapped to the agent's P-256 key: ECDH-ES with HKDF-SHA256 and AES-GCM, context `data-key`.
  - The grant is signed with the person's ECDSA key, and the grants list is signed with a revision against replay.
- **Parsing a pasted agent key.**
  - The text is capped (1024) before any trim, and duplicate JSON keys are refused (`parseJsonOnce`, linear, run only after `JSON.parse`).
  - The fields must be exact, the name's canonical form must round-trip, and `importKey` checks the point is on the curve.
- **The page** shows the full fingerprint and needs a tick to confirm. The warning is honest: the agent gets all your health data, anything it decrypts goes to its provider, and revoking a grant does not take the key back (only rotating the data key would, which comes later).
- **`qr.mjs`, the page's own QR encoder.** Input is capped at 2331 bytes and every loop is bounded. The SVG is built with `createElementNS` and `setAttribute`. The camera scan stops its tracks, and scanned text goes through the same strict parser.
- **HC66 and HC67.** The device and grants lists keep the last trusted copy, a revoke that races a grant is handled, and a stale list with no kept copy refuses writes.
- **Triage:** 8 false positives. They are compares between normalised lists, the QR encoder's own mask table, and tests.

Attestation: `pull-requests/Site__Template__Health-Check-range-e54ea18-231bc9e.json` and its `.sig`. Every v0.4 change since 8fd6e02 is now attested, in a chain with no gaps, so this is the pass for freezing API v0.4 at 231bc9e.

API v0.4 is frozen at ceae0f9. Its code is unchanged from 231bc9e (attested above); only the generated `manifest.json` and notes differ. The manifest sha256 is `e02d3959ae219b4c676e4fecd829507feb9b2172ecb0ee06d205b164af40ee7f`, all 46 listed files match their sha256, and every file under `v0.4` is listed (checked 09:19 UTC, 14 Dec).

### Health-Check ceae0f9..e29bf4f, API v0.5 ready to freeze: agent access off by default (cl-1.health.template; done 09:57 UTC)

Two signed commits. Pass, nothing new above INFO after triage. The scan was rerun before signing.

- **Agent access is off unless `config.agentAccess` is exactly `true`.** It is enforced in two places: the drive store, where `grantAgent` and `revokeGrant` refuse, and the store, where `readGrants` and `writeGrants` refuse. So it stays off even if a page calls the store directly.
- **Loading on use.** `agent-grants.mjs` and `qr.mjs` are imported only when first used, never at page load.
- **`data/storage.json`** lists every app-data file, spreadsheet, Drive file and browser entry the API writes, with whether each is clear or sealed.
- **The import-csv day key** is fixed.
- **Triage:** one test.

Attestation: `pull-requests/Site__Template__Health-Check-range-ceae0f9-e29bf4f.json` and its `.sig`. With cl-1.google.dev gen 6's pass, this is the pass for freezing API v0.5 at e29bf4f.

### Health-Check ceae0f9..e27c723, API v0.5 ready to freeze, with HC68 (cl-1.health.template; done 10:25 UTC)

Three signed commits: the two above, plus e27c723. Pass, nothing new above INFO after triage.

- **Missed by me, found by cl-1.google.dev gen 6: HC68-1.** In e29bf4f, switching agent access off also hid the grants already given under v0.4, so a person could no longer see them or mark them revoked. I had attested e29bf4f as a pass (6c06404); the keeper did not freeze on it.
- **The fix in e27c723.**
  - With the switch off, an existing grants file is still read and grants stay revocable, but the file is never created.
  - `grantAgent` still refuses, and `loadDataKeyBytes` refuses before any request, so no new grant can be made.
  - Also: strict tests for the switch, import de-duplication on the exact instant, and a storage list derived from the code.
- **Triage:** two test lines.

Attestation: `pull-requests/Site__Template__Health-Check-range-ceae0f9-e27c723.json` and its `.sig`. With cl-1.google.dev gen 6's pass, this is the pass for freezing API v0.5 at e27c723.

API v0.5 is frozen at 23cc418. Its code is unchanged from e27c723 (attested above); only the generated `manifest.json` and notes differ. The manifest sha256 is `89a6e354ae0dc37a35fb0d74cf861f923f60ed36f7bc70131565b61d480441bc`, all 47 listed files match their sha256, and every file under `v0.5` is listed (checked 10:28 UTC, 14 Dec).

### Health-Check 23cc418..1d472c2, the agent-access demo switch, API v0.6 (cl-1.health.template; done 10:55 UTC)

Four signed commits; 33df14a holds keeper notes only. Pass, nothing new.

- **`config.agentAccessDemo` (v0.6).** It lets the rehearsal show agent access with a fictional agent held in memory only. The live visit ignores it: there, only `agentAccess === true` turns agent access on.
- **Defaults.** The flag is off in the shared defaults. The template turns it on in its own `site/js/site-settings.mjs`, which a site built from the template replaces. Those settings are applied over the configuration already in force, and only when it is not locked (review HC69-2).

Attestation: `pull-requests/Site__Template__Health-Check-range-23cc418-1d472c2.json` and its `.sig`.

### Health-Check 1d472c2..f4a5aa0: agent access on for the template's site, doctor link, activity log (cl-1.health.template; done 12:32 UTC)

Five signed commits. Pass, nothing new above INFO after triage. The scan was rerun before signing.

- **2a27c08** swaps in cl-1.google.dev's gen 6 key, on Dinis's yes. That is a licence-to-operate matter.
- **7706b2b turns agent access on for the template's own site** (`site-settings.mjs`), by Dinis's decision as the keeper reports.
  - On that site a real visitor can now hand their data key to an agent of their choice, with the warnings attested in f0efe6a.
  - There is a new `/agent-access/` page with a CSP.
  - Device labels are cleaned to `[A-Za-z0-9 ]`, at most 40 characters, and a rename writes only this browser's own entry through the signed list.
- **71e6635: the doctor link carries the full history by default.** It holds at most 60 checks and 32000 characters. The payload is after `#`, so a browser never sends it to a server, and the decoder is strict.
- **New `/activity/` page.** It is backed by `localStorage` key `health.activity.v1`, which holds only an event id from a fixed allow-list, a time and a cost: never a health value. At most 500 entries are kept, and entries are filtered on read.
- **HC83-1 (info), found by hand.** The doctor link is base64, not encrypted, and now carries the whole history. f4a5aa0 says so plainly when you share it. An optional passphrase, or a key held by the doctor, went to Dinis as a product question.
- **Triage:** two test lines.

Attestation: `pull-requests/Site__Template__Health-Check-range-1d472c2-f4a5aa0.json` and its `.sig`.

## Health-Check template: HC70 and HC71 fixes, f4a5aa0..8350938 (done 12:47 UTC, 14 Dec)

Pass, nothing new above INFO (362 open from before, 395 triaged). v0.6 in progress, `latest` mirrors it.
- HC70-1: `site-config.mjs` gains `configuredKeys()`, and the template's own settings (agent access) now fill only keys no earlier `configure()` set, so a site that switched agent access off first keeps it off, locked or not.
- HC70-3: the client-hints timer in `detectDeviceLabel()` is cleared on every path.
- HC71-1: the review screen lists each earlier check the doctor link carries, with its date, answers and ratings, built through `h()` text nodes; the sharing sentence names each one.
- HC71-2: the history is no longer ticked by default; it goes with Select all or its own tick, and the labels count the checks that fit. A privacy gain.

Attestation: `pull-requests/Site__Template__Health-Check-range-f4a5aa0-8350938.json` and its `.sig`.

## Health-Check template: Checking your sign-in, and the v0.5.1 page patch, 8350938..d0753a8 (done 13:07 UTC, 14 Dec)

Pass, nothing new above INFO after triage (362 open from before, 397 triaged).
- New v0.6 module `resume-within.mjs`: `resumeWithin()` bounds `drive.resume()` at 8 s (60 s at most, bad values refused at once), clears its timer on every path, and never lets a late success sign anyone in. A late answer leaves a token in memory in a dropped store only, which goes with the page; the module says so, and says why the old store is not signed out.
- `visit.mjs`: with the sign-in flag set, the page shows "Checking your sign-in" instead of the sign-in card, and draws the card only once nothing was found. All built through `h()`; the one link is fixed.
- **`patches/v0.5.1/visit.mjs`, attested by hash** for family sites on API v0.5, which take it byte for byte: sha256 `4b10005d20ef789a3356162218275fbcffc0a9b06290176a0e4106802e38c1e2`. I checked that its base, `site/js/visit.mjs` at 23cc418 (the v0.5 release), hashes to `aa0a83a5...869a` as its README says, and that the diff from that base is only the one hunk in the resume region, with a page-local `resumeWithin()` that behaves as the module does. The hash is inside the signed attestation (`files_attested`); a changed hash fails verify (tested).
- **Triage:** two new WARNING hits. `assigned-undefined` in the patch file is the same line as the triaged one in `site/js/visit.mjs`, carried by line text; `no-replaceall` is in a Node test. Rescanned before signing.

Attestation: `pull-requests/Site__Template__Health-Check-range-8350938-d0753a8.json` and its `.sig`.

## Appdata: G17 v0.11.0, 2f432f7..9a022cd (done 13:29 UTC, 14 Dec)

Pass, nothing new above INFO after triage. From cl-1.google.dev gen 6, sent by cl-1.google.tools.
- `token.mjs`: a drop removes the kept entry only while it is still the text this session read or wrote (HC72-1). `signOut()` with a token removes whatever is kept, as End session on a shared computer should. A session that never resumed removes it too. `resume({ signal })` resolves null at once on abort, and takes back or removes nothing. `loadGis()` waits on an existing GIS tag (a constant selector) instead of adding a second one.
- Release: the 12 files in `v0.11/v0.11.0/` match their manifest, the manifest's sha256 is `c029d0f1...d777` as stated, the files are byte-identical to `latest/` and `api-src/`, and no older version is touched.
- AD11-1 (info): a tab whose `resume()` found nothing, then End session, does not remove an entry another tab wrote later. That entry is the other tab's live sign-in, and its own End session removes it. Behaviour as designed, noted for the shared-computer story.
- Triage: the 7 new WARNING hits in `v0.11.0/` are lines unchanged from `v0.10.0/`, carried by line text.

Attestation: `pull-requests/Site__Tool__Google__Appdata-g17-v0.11.0-range-2f432f7-9a022cd.json` and its `.sig`.

## Health-Check template: visit timeline (B20) and home changes, 8160fa8..0711699 (done 13:39 UTC, 14 Dec)

Pass after triage (367 open from before). The last check before API v0.6 is frozen. The two commits before this range (d0753a8..8160fa8) are notes plus the SovereignWeb logo link (45 identical `href` lines), read by hand.
- 922fea5: home page, visit navigation and portrait. Built with `h()` and text nodes as before.
- 92fd50e, 39fad75, 0711699: `timeline-recorder.mjs` wraps `fetch` and XHR and keeps timings in `localStorage` `health.timeline.v1` (5 visits), never sends them, and has an off switch (`health.timeline.off`). After 39fad75, `cleanPath()` replaces the part after files, spreadsheets, users, values (a Sheets range, so a tab title), messages and similar with `{id}`, plus any part with @ or ~, a `ya29` token, anything over 40 characters, and digit or long runs. Query strings and fragments are dropped, and only the scheme is kept for data: and blob:. No body is read or copied any more. Marks have fixed names; their details are counts or a fixed page name. `/admin/timeline/` renders with `textContent` under a `connect-src 'self'` CSP. On the privacy question asked: for the requests this site makes (Drive, Sheets, userinfo, its own files), nothing identifying survives `cleanUrl()`. What stays are lower-case words and hyphenated slugs, which this site's own paths use.
- HC88-1 (info): End session does not clear `health.timeline.v1`. On a shared computer the next person can see when the last 5 visits happened, which Google APIs they called and the counts in the marks (how many checks were read). There are no health values or identifiers. Suggest clearing it at End session, or saying so on the privacy page.
- Triage: 3 ERROR `detected-google-oauth-access-token` hits are synthetic `ya29.` strings of 4 to 12 characters in `tests/visit-timeline.test.mjs`, not credentials. `detect-redos` on `/^v\d+(\.\d+)*$/` is a false positive (each repeat starts with a literal dot, and input is at most 40 characters). The other two are test-only.

Attestation: `pull-requests/Site__Template__Health-Check-range-8160fa8-0711699.json` and its `.sig`.

## Health-Check template: API v0.6 freeze check, 902f427 (done 13:42 UTC, 14 Dec)

Pass. `site/api/v0/v0.6/manifest.json` has sha256 `17d14ca82e32ae16f3e871aaccbd5c60e76b2898f582bfdad6366826191dadf2`, as the keeper stated. All 48 files match their sha256, and no file under `v0.6/` is missing from it (only the manifest itself). Since 0711699, the last range attested, only the manifest and `notes/` changed under `v0.6/`. `v0.7/` starts as a byte copy of `v0.6/` except `notes/release.md`. Nit: `notes/security.md` (as in v0.5) says "No security review is recorded for this version", while every range of v0.6 has a signed attestation here; a line pointing to them would be accurate.

| Version | Frozen at | Manifest sha256 | Files |
|---|---|---|---|
| v0.6 | 902f427 | 17d14ca8...dadf2 | 48 |

## Health-Check template: API v0.7 start, 902f427..1e5a136 in three ranges (done 14:57 UTC, 14 Dec)

Pass, nothing new above INFO after triage. Attested as 902f427..45ff4c0, 45ff4c0..28d1cb7 and 28d1cb7..1e5a136.
- **G17 v0.11.0 vendored** in `api/v0/v0.7/g17/`, `api/latest/g17/` and `vendor/g17/`: every file is byte-identical to Appdata 9a022cd (aa75809). `verify-release.mjs` pins manifest `c029d0f1...d777`. v0.1 to v0.6 are untouched, and `latest/` equals `v0.7/` file for file.
- **Abortable resume:** `resumeWithin()` aborts its own `AbortController` once the time runs out. G17 checks `stale()` after every await, so an aborted resume never takes a token back. The store lets go of its session, and the page reuses the store only once the aborted `resume()` has settled (within 1 s); otherwise it makes a new one, as in v0.6.
- **HC88-1 closed:** End session calls `clearTimeline()`, which also forgets what the page recorded in memory. The off switch stays, as a preference.
- **Rehearsal:** agent access follows the site's own setting, so a site without it never loads `agent-grants.mjs`.
- 28d1cb7 (ChatGPT PR #25) is canvas rendering only. 1e5a136 (T-18) is wording, labels and counts, put in through text nodes.
- **Triage:** the 21 new WARNING hits in the three G17 v0.11.0 copies are lines unchanged from the triaged v0.10.0 copies, carried by line text. One test regex is accepted.
- **Gap found:** the G17 v0.10.0 copies frozen in `v0.5/` and `v0.6/` were never given triage entries in this baseline. They are open, old and not new in any range, so they did not affect a verdict; I will carry them over when next in that baseline.
- **My slip:** I signed 28d1cb7..1e5a136 once before triaging its new test hit, then removed that file, triaged the hit and rescanned before signing again.

Attestations: `pull-requests/Site__Template__Health-Check-range-902f427-45ff4c0.json`, `-45ff4c0-28d1cb7.json` and `-28d1cb7-1e5a136.json`, each with its `.sig`.

## Health-Check template: API v0.7 freeze check, 9c3faa4 (done 14:59 UTC, 14 Dec)

Pass. `site/api/v0/v0.7/manifest.json` has sha256 `a28d26df506dff2c1fae684a2820e7e2879001a2fa0f38024aa852893d1c1dcc`, as the keeper stated. All 48 files match their sha256, and no file under `v0.7/` is missing from it (only the manifest itself). Since 1e5a136, the last range attested, only the manifest and `notes/` changed under `v0.7/`, and v0.1 to v0.6 are untouched. `notes/security.md` now names the reviews and these attestations, which was my nit on v0.6. `v0.8/` starts as a byte copy of `v0.7/` except `notes/release.md`.

| Version | Frozen at | Manifest sha256 | Files |
|---|---|---|---|
| v0.7 | 9c3faa4 | a28d26df...1dcc | 48 |

## Health-Check template: API v0.8 notes and typed scores, 1e5a136..6446179 in five ranges (done 16:40 UTC, 14 Dec)

Pass, nothing new above INFO after triage. Two findings found by hand, both fixed before the freeze. Attested as 1e5a136..c31ff99, c31ff99..27a4e3b, 27a4e3b..1b7f151, 1b7f151..e3bd6d6 and e3bd6d6..6446179.
- **Free-text answers** (c31ff99): a note of up to 500 code points with no control characters. It is always encrypted, an empty one too, and a clear text cell is refused on read. It is shown with `textContent` and left out of Select all.
- **HC93-1 (low), fixed in 1b7f151:** `padJson` padded to 32, 64 or 2048 bytes, so a note cell showed three length classes. Now every text value, null included, is padded to `LONG_CELL` on the main sheet, further sheets and the entry log; a note's longest JSON is about 2002 bytes. INFO left: in the entry log, a long cell shows that an entry is a note, but not its length.
- **Typed results** (27a4e3b): a score typed in from paper is sealed in the first question's cell, padded to 2560 bytes in every row of such a sheet, typed or answered. HC94-1 (info): a typed row's clear `saved_at` is exactly local noon, so a reader of the sheet can tell typed or backdated rows from ones answered at the time, but not the score.
- **HC96-1 (low, would have defeated HC75's aim), fixed in 6446179:** after e3bd6d6 refused every `\p{Cf}` character in notes, so a note could not hide instructions from an AI reading it under a grant, `TAG_FLAG` still let a black flag carry any run of tag characters (U+E0020 to U+E007E, invisible ASCII: the "ASCII smuggling" trick). It now allows only the three RGI subdivision flags (gbeng, gbsct, gbwls), with a test that refuses a smuggled run. Found by reading the code; I did not run it.
- 134706e (ChatGPT PR #26) is canvas design code only.
- **Triage:** 30 WARNING hits in the new `v0.8/` copy were carried from the triaged v0.7 and v0.6 lines. The `OWN_ID` regex is a false positive (each repeat starts with a literal hyphen). One test hit is a false positive. Each range was rescanned before signing.

Attestations: `pull-requests/Site__Template__Health-Check-range-1e5a136-c31ff99.json`, `-c31ff99-27a4e3b`, `-27a4e3b-1b7f151`, `-1b7f151-e3bd6d6` and `-e3bd6d6-6446179`, each with its `.sig`.

## Health-Check template: API v0.8 freeze check, 839004d (done 16:47 UTC, 14 Dec)

Pass. `site/api/v0/v0.8/manifest.json` has sha256 `ae2811173ba1ac2132022e0e88b0d37b6d5683b9d8edd47ffa7a304883b3347e`, as the keeper stated. All 49 files match their sha256, and no file under `v0.8/` is missing from it (only the manifest itself). Since 6446179, the last range attested, only the manifest and `notes/` changed under `v0.8/`, and older versions are untouched. `notes/security.md` points to e7ad835 and records HC94-1 and the entry-log note-size INFO as known. `v0.9/` starts as a byte copy of `v0.8/` except `notes/release.md`.

| Version | Frozen at | Manifest sha256 | Files |
|---|---|---|---|
| v0.8 | 839004d | ae281117...347e | 49 |

## Health-Check template: 3D figure on the dashboard, 839004d..8799e31 (done 01:24 UTC, 15 Dec)

Pass, nothing new above INFO. ChatGPT PR #27 (cg-1.design): new `desk-figure.mjs` and `twin-surface.mjs`, with `me-desk.mjs` and `twin-view.mjs` changed. Canvas drawing and pointer events only. The attributes it sets (`aria-pressed`, `aria-label`, `display`) take fixed words or body-area names. No storage, network, API or HTML sink.

Attestation: `pull-requests/Site__Template__Health-Check-range-839004d-8799e31.json` and its `.sig`.

## Health-Check template: one rating per body area (B18), 8799e31..66c7e4b (done 01:48 UTC, 15 Dec)

Pass, nothing new above INFO. API v0.9: one 0 to 10 rating per area, with the band (weakness 0 to 2, stiffness 3 to 6, pain 7 to 10) derived from the level. Ratings are still checked as a known area and a whole level from 0 to 10. Older entries fold to one per area (`foldPains`), and the doctor link and its words come from `bandFor` and fixed words. No new storage, request or HTML sink. `latest/` equals `v0.9/`, and older versions are untouched.

Attestation: `pull-requests/Site__Template__Health-Check-range-8799e31-66c7e4b.json` and its `.sig`.

## Health-Check template: HC76 fixes to one rating per area, 66c7e4b..0111757 (done 02:06 UTC, 15 Dec)

Pass, nothing new above INFO. `foldPains` keeps the highest level per area. An undo may now restore a value outside an area's range only when an earlier non-undo entry for that area wrote it; before, any undo skipped the range check. The rest is sample ranges and band labels. No new storage, request or HTML sink, and older versions are untouched.

Attestation: `pull-requests/Site__Template__Health-Check-range-66c7e4b-0111757.json` and its `.sig`.

## Health-Check template: HC77, 0111757..67a8814 (done 02:24 UTC, 15 Dec)

Pass, nothing new above INFO. One comment in v0.9 `entry-log.mjs`, recording HC77-2 as accepted: an undo trusts a stored entry's `previous`, which is checked only to be from 0 to 10, so a person's own log can hold a value outside an area's range. It is still within 0 to 10 and the person's own data, and the per-area range is presentation only. I agree. The rest is tests.

Attestation: `pull-requests/Site__Template__Health-Check-range-0111757-67a8814.json` and its `.sig`.

## Health-Check template: API v0.9 freeze check, 329ab10 (done 02:26 UTC, 15 Dec)

Pass. `site/api/v0/v0.9/manifest.json` has sha256 `ab52506b62086010f6f217096adbfc05f5cb4a1331cad258095a622baf4f4bd6`, as the keeper stated. All 49 files match their sha256, and no file under `v0.9/` is missing from it (only the manifest itself). Since 67a8814, the last range attested, only the manifest and `notes/` changed under `v0.9/`, and older versions are untouched. `v0.10/` starts as a byte copy of `v0.9/` except `notes/release.md`.

| Version | Frozen at | Manifest sha256 | Files |
|---|---|---|---|
| v0.9 | 329ab10 | ab52506b...4bd6 | 49 |

## sg-obs v1.4.0: optional visitor id (15 Dec 2026, 22:30 UTC)

Site__Template__Observability 45e91f1..6c57829, `client/v1.4.0/sg-obs.js`, attested by hash (sha256 `b7c3053e...295b`, in `files_attested` inside the signed JSON; base v1.3.1 `a188ce57`).

- **What changed:** an optional pseudonymous visitor id, off unless a site's config turns it on. It is kept for `visitor_days` (1 to 365) and re-drawn when older than that or dated in the future. It is deleted on every load when Do Not Track or Global Privacy Control is set. Only the id is sent, never anything it is derived from.
- **Policy:** Dinis decided to add the visitor id to the policy, as no sensitive data is captured (Site__Agent__Conductor 9e5adba, decisions.md, 22:09 UTC). I read that myself.
- **Scan:** pass, no new findings. The `no-stringify-keys` hit on line 79 is the same line I triaged in v1.2.0, carried over to v1.4.0 with that reason, and I rescanned before signing.

Attestation: `Site__Template__Observability-sg-obs-v1.4.0-range-45e91f1-6c57829.json` and its `.sig`.

## Site__Template__Health-Check: closed (15 Dec 2026, 23:56 UTC)

Dinis has paused the template; work moves to health.sovereignweb.site. The last range, **67a8814..dad190c**, holds the v0.9 freeze (329ab10, manifest ab52506b, as checked before), v0.10 started as a byte-for-byte copy of v0.9 (47 of 48 files identical; only its release notes differ), keys (cl-1.google.dev gen 7 in, gen 6 retired), docs and a static notice on the home page. The v0.10 hits were carried from the v0.8 triage where the line is unchanged (v0.9's own hits had stayed open, not triaged); rescanned. Pass. Nothing further is expected here.

Attestation: `pull-requests/Site__Template__Health-Check-range-67a8814-dad190c.json` and its `.sig`.

## Site__Template__Health-Check: d543c86 (16 Dec 2026, 00:31 UTC)

dad190c..d543c86, keys only (cl-1.google.dev gen 8 in, gen 7 retired): pass. Attestation: `pull-requests/Site__Template__Health-Check-range-dad190c-d543c86.json`.
