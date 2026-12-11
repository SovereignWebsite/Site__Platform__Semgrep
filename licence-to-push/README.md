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
