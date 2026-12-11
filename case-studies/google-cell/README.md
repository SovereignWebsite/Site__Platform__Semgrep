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
