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
2. **The real security surface is the Google sign-in, and it is well built.** `api-src/base.mjs` in Site__Tool__Google__Drive:
   - sends a random `state` and compares it on return;
   - clears the token from the URL with `history.replaceState` before anything else;
   - refuses a token granted wider scopes than it asked for;
   - keeps the token encrypted under a non-extractable key in IndexedDB, for its hour only;
   - sends the token only in an Authorization header, and revokes it on sign-out;
   - writes output with `textContent`, never `innerHTML`.
3. **So the work is to turn those decisions into rules** (`rules/google-oauth.yml`, with tests) that fail a push if a later change removes one. Six rules: OAuth request without `state`; `include_granted_scopes`; broad scope without a written reason; a token from the redirect reaching storage, a log, the page or a URL (taint mode); a token read from the fragment without clearing it in the same function; HTML written from a value.
4. **Regression test.** A copy of base.mjs with the `state` parameter and the `replaceState` line removed: both rules fire (`google-oauth-request-without-state`, `google-redirect-token-left-in-url`).
5. **Two real findings, low severity.** Drive API v0.1.0 and v0.2.0, superseded but still published under `site/api/`, send `include_granted_scopes: 'true'` (v0.1.0 line 89, v0.2.0 line 78), so a page pinned to them can receive a token wider than it asked for. v0.3.0, the latest, does not. These versions are kept unchanged on purpose; the choice is the cell's whether to mark them deprecated in `versions.json` or the changelog.
6. **Rule tuning, again.** The broad-scope rule first flagged Drive's `SCOPES` table, where `drive` and `drive.readonly` are offered with "RESTRICTED" written beside them. That is the documented choice the rule asks for, so a scope with a reason on its line now passes.

## Signed attestation

`Site__Tool__Google__Drive-1ff5fbda63bc.json` (+ `.sig`): 45 results, 13 dropped by tuning, 21 triaged, 11 open (9 GitHub Actions by tag, 2 the include_granted_scopes findings above), verdict pass (no open ERROR). Signed by cl-1.security.semgrep@dinis; check with `licence-to-push/gate.sh verify <file> <clone of Site__Tool__Google__Drive> site/keys`.

## Next, with the cell's conductor

- Where findings go, and how this case study is published.
- Offer cl-1.google.dev the Licence to Push loop on its next push of the APIs.
- Rules for the parts not yet built: the Chat relay page and the Gmail send path, once their code is pushed.
