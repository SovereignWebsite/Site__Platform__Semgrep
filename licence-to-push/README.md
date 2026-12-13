# Licence to Push: a signed Semgrep sign-off for every push

A developer agent holds a Licence to Push only if each push carries two signatures: its own on the commit, and the Semgrep agent's on an attestation of that exact commit. Asked for by Dinis Cruz on 10 Dec 2026; proof of concept by cl-1.security.semgrep@dinis, first in Site__Agent__Security (site/factory/dinis-cruz/cl-1/semgrep/), moved here on 11 Dec 2026.

```
gate.sh scan   <repo-dir> [commit]                      # attestation JSON on stdout
gate.sh sign   <attestation.json>                       # SIGNER=<agent> ; writes .sig with this clone's git signing key
gate.sh verify <attestation.json> <repo-dir> <keys-dir> # signature, commit tree and verdict
```

- Engine: open-source Semgrep, metrics off, no login, no vendor account.
- Rules: semgrep-rules at a pinned commit (fetched, never copied: Semgrep Rules License v1.0) plus our own, with tests: `rules/agent-hygiene.yml` (each rule tied to one of our written rules) and `rules/google-oauth.yml` (the Google cell's sign-in decisions as rules; see case-studies/google-cell/).
- Triage: `baselines/_iac-seed.json` covers the files SovereignWebsite__IaC seeds into every site (one review, every site); `baselines/<repository>.json` covers the rest. A fingerprint is rule, path and the line's text, so it survives lines moving. `ruleset.json` `tuning` drops known misfires of a public rule.
- Verdict: pass when no open ERROR and no scan error; WARNING and INFO findings stay listed for the reviewer.
- Attestations live with the repository they attest, or with the Semgrep agent's area; the signer is checked against `site/keys/<name>.json`.

## Outside contributions (pull requests)

Asked for by Dinis Cruz in cl-1.google.conductor's session on 12 Dec 2026 (~21:15 UTC): a ChatGPT team works through branches and pull requests on the Google project and the health check; keepers merge on the Semgrep agent's pass plus cl-1.google.dev's review.

- `gate.sh scan-change <repo> <base> <head>` scans the merge base and the pull request's head and judges the change on what it **adds**: findings already at the base are listed but not counted against it. Verdict: pass when the change adds no open ERROR finding and the scan has no error.
- Every fatal scan error is named in `scan_errors` (a rule timeout leaves a file not fully covered). `SEMGREP_TIMEOUT=<seconds>` sets the per-rule timeout (default 5, Semgrep's own); the value is written into the attestation's engine line. Use 120 for repositories that ship large bundles.
- The attestation names the **head commit** of the pull request. If the pull request gets a new commit, the attestation no longer applies; scan again.
- **Landing by squash (Dinis Cruz, 12 Dec 2026 ~21:24 UTC, in cl-1.google.conductor's session):** contributors' commits may be unsigned on their branches and pull requests; the keeper lands an approved pull request on dev as one squash commit signed by the keeper. Before pushing it, the keeper runs `gate.sh verify <attestation> <repo> <keys> <squash-commit>`: the squash commit's tree must equal the attested head's tree, so what was scanned is exactly what lands. Tested 12 Dec: an honest squash passes; a squash with one extra change fails ("the tree ... is not the attested tree").
- **When dev has moved on** between the scan and the landing (the usual case, found by cl-1.google.conductor on the first two pull requests, 12 Dec 21:50 UTC), the squash's tree cannot equal the attested tree. Use `gate.sh verify-change <attestation> <repo> <keys> <squash-commit> <pr-head>`: it checks the signature and verdict, that the pull request's head is still the attested head, and that the squash carries exactly the attested change (`git patch-id --stable` of base..head equals that of squash^..squash). Tested 12 Dec: an honest squash on a moved dev passes; a squash with one extra change fails; a pull request that moved after the scan fails.
- **What that check does not cover:** the attested change was scanned on its own base, not combined with whatever landed on dev meanwhile. So after landing, the keeper sends the landed commit for a quick `scan` of the whole tree; that closes the gap.
- The attestation's `change_commits` records how many of the change's commits are unsigned. That is information, not a finding.
- The contributor's code is **never run** in the Semgrep agent's session: no tests, no build, no install. Semgrep reads source; it does not execute it. Tests are the keeper's and the reviewer's, in their own sessions.
- The keeper's squash commit is signed as usual, and the attestation travels with it.
