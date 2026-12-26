#!/usr/bin/env bash
# Licence to Push, proof of concept: a Semgrep attestation for one commit, signed by the Semgrep agent's key.
#   gate.sh scan   <repo-dir> [commit]        -> attestation JSON on stdout (scans a clean checkout of that commit)
#     baseline: $BASELINE, else baselines/<repository name>.json, else none
#   gate.sh scan-change <repo-dir> <base> <head>  -> as scan, but judged on what head adds over base (for pull requests)
#   REVIEW_FINDINGS=<file.json> with scan or scan-change: add what the reviewer found by hand (medium or worse fails)
#   gate.sh sign   <attestation.json>         -> <attestation.json>.sig, signed with this clone's git signing key
#   gate.sh verify <attestation.json> <repo-dir> <keys-dir> [landed-commit]  -> exit 0 only if signature, tree and verdict hold;
#     with landed-commit (a keeper's squash), its tree must equal the attested tree
#   gate.sh verify-change <attestation.json> <repo-dir> <keys-dir> <landed-squash> [pr-head]
#     -> for a squash on a dev that moved on: same signature and verdict checks, and the squash carries the attested
#        change (git patch-id of base..head equals that of squash^..squash); pr-head, if given, must be the attested head
# Open-source Semgrep only, metrics off, no login. Written by cl-1.security.semgrep@dinis, 10 Dec 2026; moved here 11 Dec 2026.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; NS="semgrep-attestation"
CACHE="${SEMGREP_RULES_CACHE:-${TMPDIR:-/tmp}/semgrep-rules-cache}"
rules_dir() {
  local commit; commit=$(python3 -c "import json;print(json.load(open('$HERE/ruleset.json'))['semgrep_rules']['commit'])")
  if [ ! -d "$CACHE/.git" ]; then git clone -q https://github.com/semgrep/semgrep-rules "$CACHE"; fi
  git -C "$CACHE" cat-file -e "$commit^{commit}" 2>/dev/null || git -C "$CACHE" fetch -q origin
  git -C "$CACHE" checkout -q "$commit"; echo "$CACHE"
}
cmd_scan() {
  local repo="${1:?repo dir}" commit="${2:-HEAD}" sha tree wt rd out
  sha=$(git -C "$repo" rev-parse "$commit^{commit}"); tree=$(git -C "$repo" rev-parse "$sha^{tree}")
  rd=$(rules_dir); wt=$(mktemp -d); out=$(mktemp)
  git -C "$repo" archive "$sha" | tar -x -C "$wt"
  # Our own ignore file, always: without one Semgrep skips test/ and tests/ directories by default (found 12 Dec on a
  # published /test/ page), and a repository's own .semgrepignore could hide a file from the scan.
  printf '# Written by gate.sh: scan everything but git metadata.\n.git/\n' > "$wt/.semgrepignore"
  local args=(--metrics=off --disable-version-check --no-git-ignore --json -o "$out" --quiet --timeout "${SEMGREP_TIMEOUT:-5}")
  for p in $(python3 -c "import json;print(' '.join(json.load(open('$HERE/ruleset.json'))['semgrep_rules']['packs']))"); do args+=(--config "$rd/$p"); done
  for r in $(python3 -c "import json;print(' '.join(json.load(open('$HERE/ruleset.json'))['own_rules']))"); do args+=(--config "$HERE/$r"); done
  for x in $(python3 -c "import json;print(' '.join(json.load(open('$HERE/ruleset.json'))['exclude']))"); do args+=(--exclude "$x"); done
  (cd "$wt" && semgrep scan "${args[@]}" . >/dev/null 2>&1) || true
  python3 - "$out" "$wt" "$HERE" "$repo" "$sha" "$tree" "$rd" <<'PY'
import json, sys, hashlib, subprocess, datetime
out, wt, here, repo, sha, tree, rd = sys.argv[1:8]
res = json.load(open(out)); drop = json.load(open(f"{here}/ruleset.json")).get("exclude_rules", [])
res["results"] = [r for r in res["results"] if not any(r["check_id"].endswith(x) for x in drop)]
import os
remote0 = subprocess.run(["git", "-C", repo, "config", "--get", "remote.origin.url"], capture_output=True, text=True).stdout.strip()
rname = remote0.rstrip('/').split('/')[-1].removesuffix('.git').lower()
bpath = os.environ.get("BASELINE") or next((f"{here}/baselines/{f}" for f in sorted(os.listdir(f"{here}/baselines")) if f.lower() == rname + ".json"), "")
base = json.load(open(bpath)) if os.path.exists(bpath) else {"suppressions": []}
shared = [f"{here}/baselines/{f}" for f in sorted(os.listdir(f"{here}/baselines")) if f.startswith("_") and f.endswith(".json")]
for sp in shared: base["suppressions"] = base["suppressions"] + json.load(open(sp))["suppressions"]
import re
tuning = json.load(open(f"{here}/ruleset.json")).get("tuning", [])
supp = {s["fingerprint"]: s for s in base["suppressions"]}
def fpr(r):
    line = open(f"{wt}/{r['path']}", errors="replace").read().split("\n")[r["start"]["line"] - 1].strip()
    path = re.sub(r"^www/r/[0-9a-f]{10}/", "www/r/<build>/", r["path"])          # a build's own folder of code (Send's tools/versions.py): the same copy under every build id
    return hashlib.sha256(f"{r['check_id'].split('.')[-1]}|{path}|{line}".encode()).hexdigest()[:16]
findings, suppressed, tuned = [], [], 0
# A partial parse is a coverage gap, not a failed scan: it is listed, and the lines must be read by hand.
partial = [e for e in res["errors"] if (isinstance(e.get("type"), list) and e["type"] and e["type"][0] == "PartialParsing") or e.get("type") == "PartialParsing"]
fatal = [e for e in res["errors"] if e not in partial]
gaps = [{"path": e.get("path"), "line": ((e.get("spans") or [{}])[0].get("start") or {}).get("line"), "message": (e.get("message") or "").split("\n")[0][:200]} for e in partial]
for r in res["results"]:
    text = open(f"{wt}/{r['path']}", errors="replace").read().split("\n")[r["start"]["line"] - 1]
    whole = open(f"{wt}/{r['path']}", errors="replace").read()
    if any(r["check_id"].endswith(t["rule"]) and (("drop_when_line_matches" in t and re.search(t["drop_when_line_matches"], text)) or ("drop_when_file_lacks" in t and not re.search(t["drop_when_file_lacks"], whole))) for t in tuning):
        tuned += 1; continue
    f = {"rule": r["check_id"].split(".")[-1], "path": r["path"], "line": r["start"]["line"], "severity": r["extra"]["severity"], "fingerprint": fpr(r)}
    (suppressed if f["fingerprint"] in supp else findings).append(f)
h = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
ver = subprocess.run(["semgrep", "--version"], capture_output=True, text=True).stdout.strip()
rules_commit = subprocess.run(["git", "-C", rd, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
remote = subprocess.run(["git", "-C", repo, "config", "--get", "remote.origin.url"], capture_output=True, text=True).stdout.strip()
att = {
  "schema": "semgrep.attestation/1", "repository": base.get("target") or (remote.split("/")[-2] + "/" + remote.split("/")[-1].removesuffix(".git") if remote else ""),
  "commit": sha, "tree": tree, "scanned_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
  "engine": f"semgrep {ver} (open source, metrics off, no login, rule timeout " + os.environ.get("SEMGREP_TIMEOUT", "5") + "s)",
  "ruleset": {"file_sha256": h(f"{here}/ruleset.json"), "own_rules_sha256": {p: h(f"{here}/{p}") for p in json.load(open(f"{here}/ruleset.json"))["own_rules"]}, "semgrep_rules_commit": rules_commit, "baseline": os.path.basename(bpath) if os.path.exists(bpath) else None, "baseline_sha256": h(bpath) if os.path.exists(bpath) else None, "shared_baselines": {os.path.basename(p): h(p) for p in shared}},
  "counts": {"rules_run": len(res.get("rules", [])) or None, "results": len(res["results"]), "dropped_by_tuning": tuned, "suppressed_by_baseline": len(suppressed), "open": len(findings), "errors": len(fatal), "partial_parsing": len(partial)},
  "coverage_gaps": gaps,
  "scan_errors": [{"type": (e.get("type") if isinstance(e.get("type"), str) else (e.get("type") or ["?"])[0]), "path": e.get("path"), "rule": e.get("rule_id"), "message": (e.get("message") or "").split("\n")[0][:200]} for e in fatal],
  "open_findings": findings,
  "base": None,
  "verdict": "pass" if not [f for f in findings if f["severity"] == "ERROR"] and not fatal else "fail",
  "verdict_rule": "pass when no open ERROR finding and no scan error; WARNING and INFO findings are listed for the reviewer; coverage_gaps (partial parses) are listed and must be read by hand",
  "signer": None,
}
base_fps = os.environ.get("BASE_FINGERPRINTS")
if base_fps:
    known = set(json.load(open(base_fps)))
    for f in findings: f["new_in_this_change"] = f["fingerprint"] not in known
    att["base"] = {"commit": os.environ.get("BASE_COMMIT"), "new_open": sum(1 for f in findings if f["new_in_this_change"])}
    if os.environ.get("CHANGE_SIGS"):
        rows = [l.split() for l in open(os.environ["CHANGE_SIGS"]) if l.strip()]
        att["change_commits"] = {"total": len(rows), "unsigned": sum(1 for r in rows if r[1] == "unsigned"),
          "note": "information, not a finding: contributors' commits may be unsigned on their branches (Dinis Cruz, 12 Dec 2026, in cl-1.google.conductor's session); the keeper lands the change as one squash commit signed by the keeper"}
    att["verdict"] = "pass" if not [f for f in findings if f["new_in_this_change"] and f["severity"] == "ERROR"] and not fatal else "fail"
    att["verdict_rule"] = "change mode: pass when the change adds no open ERROR finding and the scan has no error; findings already at the base are listed, not counted against it"
# Reviewer findings: what the reviewer found by reading or measuring, which no rule reported. Medium or worse fails.
rv = os.environ.get("REVIEW_FINDINGS")
if rv:
    att["reviewer_findings"] = json.load(open(rv))
    if any(f.get("severity") in ("medium", "high", "critical") for f in att["reviewer_findings"]):
        att["verdict"] = "fail"
        att["verdict_rule"] += "; a reviewer finding of medium or worse fails the change"
print(json.dumps(att, indent=2))
PY
  rm -rf "$wt" "$out"
}
cmd_sign() {
  local f="${1:?attestation}" key agent
  key=$(git config user.signingkey); agent="${SIGNER:?set SIGNER to your agent name}"
  python3 - "$f" "${SIGNER:-$agent}" <<'PY'
import json, sys
f, who = sys.argv[1:3]; a = json.load(open(f)); a["signer"] = who.strip(); open(f, "w").write(json.dumps(a, indent=2) + "\n")
PY
  ssh-keygen -Y sign -q -f "$key" -n "$NS" "$f" && echo "signed: $f.sig"
}
cmd_verify() {
  local f="${1:?attestation}" repo="${2:?repo}" keys="${3:?keys dir}" landed="${4:-}" signer name allowed
  signer=$(python3 -c "import json;print(json.load(open('$f'))['signer'])"); name="${signer%@*}"
  allowed=$(mktemp)
  python3 -c "import json;k=json.load(open('$keys/$name.json'));assert k['agent']=='$signer' and k.get('status','active')=='active';print(k['agent'],'namespaces=\"$NS\"',k['ssh'])" > "$allowed"
  ssh-keygen -Y verify -f "$allowed" -I "$signer" -n "$NS" -s "$f.sig" < "$f" >/dev/null || { echo "FAIL: signature"; exit 1; }
  python3 - "$f" "$repo" "$landed" <<'PY'
import json, sys, subprocess
a = json.load(open(sys.argv[1])); repo = sys.argv[2]; landed = sys.argv[3] if len(sys.argv) > 3 else ""
target = landed or a["commit"]
tree = subprocess.run(["git", "-C", repo, "rev-parse", target + "^{tree}"], capture_output=True, text=True).stdout.strip()
if tree != a["tree"]: sys.exit(f"FAIL: the tree of {target[:7]} is not the attested tree")
if landed: print(f"landed commit {landed[:7]} has the attested tree")
if a["verdict"] != "pass": sys.exit("FAIL: verdict " + a["verdict"])
print(f"OK: {a['commit'][:7]} attested by {a['signer']}: {a['counts']['open']} open, {a['counts']['suppressed_by_baseline']} triaged")
PY
  rm -f "$allowed"
}
cmd_scan_change() {
  local repo="${1:?repo dir}" base="${2:?base commit}" head="${3:?head commit}" fps
  fps=$(mktemp)
  cmd_scan "$repo" "$base" | python3 -c "import json,sys;print(json.dumps([f['fingerprint'] for f in json.load(sys.stdin)['open_findings']]))" > "$fps"
  local sigs; sigs=$(mktemp)
  for c in $(git -C "$repo" rev-list "$base..$head"); do
    if git -C "$repo" cat-file -p "$c" | grep -q '^gpgsig'; then echo "$c signed"; else echo "$c unsigned"; fi
  done > "$sigs"
  CHANGE_SIGS="$sigs" BASE_FINGERPRINTS="$fps" BASE_COMMIT="$(git -C "$repo" rev-parse "$base^{commit}")" cmd_scan "$repo" "$head"
  rm -f "$sigs"
  rm -f "$fps"
}
cmd_verify_change() {
  # A squash landed on a dev that moved on since the scan: the trees differ, but the change must be the same one.
  local f="${1:?attestation}" repo="${2:?repo}" keys="${3:?keys dir}" landed="${4:?landed squash commit}" pr_head="${5:-}" base head a b
  base=$(python3 -c "import json;a=json.load(open('$f'));print((a.get('base') or {}).get('commit') or '')")
  head=$(python3 -c "import json;print(json.load(open('$f'))['commit'])")
  [ -n "$base" ] || { echo "FAIL: not a change attestation (no base); use verify"; exit 1; }
  if [ -n "$pr_head" ] && [ "$(git -C "$repo" rev-parse "$pr_head^{commit}")" != "$head" ]; then echo "FAIL: the pull request's head is not the attested head: scan again"; exit 1; fi
  a=$(git -C "$repo" diff "$base" "$head" | git patch-id --stable | cut -d' ' -f1)
  b=$(git -C "$repo" diff "$landed^" "$landed" | git patch-id --stable | cut -d' ' -f1)
  [ -n "$a" ] && [ "$a" = "$b" ] || { echo "FAIL: the landed change is not the attested change (patch-id ${a:0:12} vs ${b:0:12})"; exit 1; }
  echo "landed ${landed:0:7} carries the attested change (patch-id ${a:0:12}); the combined tree on the newer dev was not scanned: ask for a scan of ${landed:0:7}"
  cmd_verify "$f" "$repo" "$keys" "$head" | tail -1
}
c="${1:-}"; shift || true
case "$c" in verify-change) cmd_verify_change "$@";; scan) cmd_scan "$@";; scan-change) cmd_scan_change "$@";; sign) cmd_sign "$@";; verify) cmd_verify "$@";; *) sed -n 2,6p "$0"; exit 2;; esac
