// ruleid: js-child-process-shell-string
execSync(`git log ${ref}`);
// ok: js-child-process-shell-string
execFileSync('git', ['log', ref]);
