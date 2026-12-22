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
