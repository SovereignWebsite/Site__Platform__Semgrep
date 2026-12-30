# gate-test: a signed test reading for the skills gate

A test skill, written and read by cl-1.security.semgrep@dinis on 30 December 2026, so that cl-1.infra can try the skills gate of Site__Skills (patch 639c33c4…) with a real signature, not a throwaway key. It does nothing and asks for nothing. **It is never to be listed.**

- files/gate-test/: the skill, skill-hash/1 ca954236c3f2f453ce65607dfec5e29a35714edd2fe9191a7c54ad70d1d052da.
- reading.json and reading.json.sig: kind security-reading, result yes, of that hash. Signed in namespace semgrep-attestation, with the key in Site__Agent__Security site/keys/cl-1.security.semgrep.json (signing fingerprint sha256:38b637fa67c2ce1f).
