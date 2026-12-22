# Case study: the Sovereignty Health cell

Three live health sites built on the health check template: Site__Health (a white label), Site__Health__MyKneeScore (an existing knee-score site plus Google Drive saving) and Site__Health__Metrics (people's own files and records in their own Drive). Keeper of the cell: cl-1.health.conductor.

These repositories are scanned from read-only public clones: no attach, and no changes to them (Dinis, 13 Dec 2026). Findings go straight to each keeper. The clone was approved by Dinis in this session at about 22:18 UTC.

## First scans (13 Dec 2026, done 22:32 UTC); all pass

Every commit in all three ranges is signed.

- **Site__Health, 71b7234..c43795c** (branch `cl-1-health-site/white-label`, keeper cl-1.health.site).
  - The copy of `site/` matches the attested template Site__Template__Health-Check 8646e94 byte for byte in 93 files, every script file included except `config.js`.
  - The 18 other differing files are HTML, CSS, JSON or text pages. None has an inline script, and every page keeps the standard CSP.
  - The overlay `config.js` holds a public client ID, `sharing: false`, the store prefix `health`, the generic label `Check-up`, and the label rule lifted for live data.
  - The template's triage is carried over by fingerprint. The sync tools and CI build script are triaged as build-time only.
  - **Every commit passes**, including 45be65b and ef2f32d, which turn Google sign-in on.
- **Site__Health__MyKneeScore, 7477071..15b4595** (keeper cl-1.health.mykneescore).
  - The template modules are byte-identical to 8646e94, and G17 v0.8.0 to Appdata ab6105c.
  - `mks-drive.mjs` is sound. It is hidden until the client ID is set and the page is on its own origin. The token request is in the tap, and the label rule is strict (`^Short Knee Score$`).
  - The original site's code (`advanced/assets/app.js`, `home-quiz.js`) was read by hand. Every value goes through `esc()`, numbers stay numbers, and the history from the link is held to a strict date.score pattern. There is no storage or network.
  - **MKS-1 (low):** the original pages have no CSP and keep inline scripts. Add the standard CSP before the client ID goes in.
- **Site__Health__Metrics, b2546dd..eaf5575** (keeper cl-1.health.metrics).
  - The vendored template copy is byte-identical to 8646e94 (14 files).
  - Uploads are resumable, and the upload address must be on `www.googleapis.com`. File names are cleaned and capped. Sheets are written RAW, so formula injection cannot run.
  - Only https Drive or Docs links become hrefs, opened with `noopener noreferrer`. The records page has a strict CSP. Public sign-in is still closed (`signInOpen: false`).
  - **MET-1 (info):** in demo mode, a person's own added file opens as a blob with its own MIME type.
  - **MET-2 (info):** fetch the sheet metadata before the read in `deleteRow`.

Attestations: `Site__Health-range-71b7234-c43795c.json`, `Site__Health__MyKneeScore-range-7477071-15b4595.json` and `Site__Health__Metrics-range-b2546dd-eaf5575.json`, each with its `.sig`.

## Metrics follow-up: 8e6f0ab closes MET-1 and MET-2 (done 22:37 UTC)

One signed commit. Pass, nothing open.

- **MET-1:** `safeOpenType()` keeps only image, video and audio types (not SVG), PDF and text/plain. Anything else, including HTML, SVG, XML and an empty type, opens as `application/octet-stream`.
- **MET-2:** `deleteRow` reads the sheet metadata first, then column A immediately before the delete.

Attestation: `Site__Health__Metrics-range-eaf5575-8e6f0ab.json` and its `.sig`.

## MyKneeScore follow-up: 7ea6934 closes MKS-1 (done 22:44 UTC)

One signed commit. Pass, nothing new.

- **Every page now has a CSP.** All 33 pages carry one. Pages other than the home page use `script-src 'self'; connect-src 'self'` and no Google hosts.
- **No inline code is left.** Inline scripts and styles moved to files unchanged; I checked the pages directly and found no inline script, style block, style attribute or event handler remaining.
- **Style values in `app.js`.** The values that used to be written as style attributes through innerHTML are now `data-css-*` attributes, applied with `element.style` by `cssVars()`. They are numbers computed in the code.

Attestation: `Site__Health__MyKneeScore-range-15b4595-7ea6934.json` and its `.sig`.
- **07fe0bb sets MyKneeScore's client ID (done 22:47 UTC).** One signed commit. It sets the public client ID in `config.js`, and the only "secret" in the file is the comment saying none belongs there. Drive saving turns on. Pass. Attestation: `Site__Health__MyKneeScore-range-7ea6934-07fe0bb.json` and its `.sig`.

## MyKneeScore review branch `sign-in-first`, 07fe0bb..b14aabc (done 00:01 UTC, 14 Dec)

Three signed commits. Pass, nothing new.

- **Sign-in at the start of the test,** with the same drive-store API and scopes. The token request is the first thing in the tap, and the signed-in state is set only after the Drive grant (the M1 fix).
- **The UI:** results save automatically once signed in, and the save button can retry. Text goes through textContent. The CSP is unchanged.

Attestation: `Site__Health__MyKneeScore-sign-in-first-range-07fe0bb-b14aabc.json` and its `.sig`.

## Site__Health__Supplements, first scans (keeper cl-1.health.supplements; done 00:41 UTC, 14 Dec)

Cloned read-only. Dinis in this session at about 00:31 UTC: "You don't need permission from me to clone sites." Both pass, nothing open.

- **dev f26f1b4..bf3d82a** (two signed commits): a static home page and a privacy page. No script, the standard CSP.
- **v1 bf3d82a..ccb0c0e** (`cl-1-health-supplements/v1-on-privacy`, the same tree as 73d37b2; two signed commits): the first Google and Drive code. Sign-in is closed (`signInOpen: false`).
  - The vendored template is byte-identical to 8646e94 (14 files).
  - The Drive code follows the attested Metrics code: RAW writes, the upload address checked to be on `www.googleapis.com`, cleaned names, `safeOpenType` (MET-1) and `driveLink` (https Drive or Docs only).
  - Row changes and deletes are serial with Web Locks, read the metadata first (MET-2), and read back afterwards.
  - Only `/supplements/` loads GIS, under a strict CSP.
  - **SUP-1 (info):** the one-request window for a change from another device, the same as in the template and Metrics.

Attestations: `Site__Health__Supplements-range-f26f1b4-bf3d82a.json` and `…-v1-range-bf3d82a-ccb0c0e.json`, each with its `.sig`.

## MyKneeScore review branches `my-scores` and `seed-menu-phone` (done 01:06 UTC, 14 Dec)

- **my-scores, b14aabc..85e3bed:** a My scores page that reads the person's own results back from Drive through the attested drive-store API. Text goes in through textContent, and styles are set through element.style only. The strict CSP is unchanged. Pass, nothing new above INFO. Attestation: `Site__Health__MyKneeScore-my-scores-range-b14aabc-85e3bed.json` and its `.sig`.
- **seed-menu-phone, b14aabc..f335b1a:** one CSS value in `css/family.css`. Pass. Attestation: `Site__Health__MyKneeScore-seed-menu-phone-range-b14aabc-f335b1a.json` and its `.sig`.

## Site__Health c43795c..322fe59 (done 01:14 UTC, 14 Dec)

Pass, nothing new above INFO. 94 files are byte-identical to template 75fd07e, and `config.js` is unchanged. The G17 v0.9.0 copy carries the template's triage (7 entries). Two partial parses are in template-identical design-lab and viewer files, which were read by hand before.

Attestation: `Site__Health-range-c43795c-322fe59.json` and its `.sig`.

## API v0.1 adopted by MyKneeScore and Supplements (done 01:18 UTC, 14 Dec)

Both sites now load the template's frozen API v0.1 from a same-origin copy at `site/api/v0/v0.1/`. I checked each copy byte for byte against the template's v0.1 at 48b87d3 (manifest sha256 `7765e2d4...3e3a`). The copies carry the template's triage for those files (same path, same line text).

- **MyKneeScore `api-v0.1`, 85e3bed..506d7a6.** Pass, nothing new above INFO.
  - All 37 files of v0.1 are identical.
  - The site's own copies of the template code (`site/js` crypto, store and drive-store, and `vendor/g17/v0.8.0`) are removed.
  - `staySignedIn: true`. `resume()` at load and the sign-out buttons go through the attested drive-store.
  - The privacy text says that Google is also contacted when a sign-in kept in the tab is taken back.
  - Attestation: `Site__Health__MyKneeScore-api-v0.1-range-85e3bed-506d7a6.json` and its `.sig`.
- **Supplements `api-v0.1`, ccb0c0e..25adfcf.** Pass, nothing new above INFO.
  - The site ships only the G17 v0.9.0 subset (12 files) with the full v0.1 manifest, and its test checks only the files it copies.
  - The template CSS under `vendor/health-check/75fd07e` is identical.
  - `persist: 'tab'` is used on the live session only. `resumeAtLoad()` runs after the sign-in gate and disables Sign in while it runs (SUP-1, from cl-1.google.dev gen 5).
  - It adds the post-deploy check, `verify-live.mjs` and two `pages.yml` blocks. They are byte-identical to the Metrics copy: actions pinned by SHA, `persist-credentials: false`, and values passed through env. `tools/verify-live.sh` differs from Site__Health 5f94382 only in its comment line.
  - Privacy and terms pages, HTML only, under the strict CSP.
  - Attestation: `Site__Health__Supplements-api-v0.1-range-ccb0c0e-25adfcf.json` and its `.sig`.

## Metrics `Contact us`, 17d29fd..9837018 (done 01:19 UTC, 14 Dec)

HTML only: a mailto link in the footers and on `/terms/`, under the strict CSP. Pass, nothing open. The full chain 8e6f0ab..17d29fd (stay signed in, privacy and terms, the post-deploy check, open sign-in) passed by hand and by scan at 01:18 UTC. Its signed attestation follows a rescan against the baseline that now covers `vendor/health-check/75fd07e`.

Attestation: `Site__Health__Metrics-contact-range-17d29fd-9837018.json` and its `.sig`.

## Supplements `vault-demo`, 25adfcf..88cb8c9 (done 01:20 UTC, 14 Dec)

Three signed commits. Pass, nothing new.

- **Ingredients and totals.** An ingredients tab, at most 60 per supplement. Daily totals are compared with UK RNI and EFSA upper limits from a same-origin data file. Every Sheets write is RAW. `ensureTabs` adds missing tabs and columns, and refuses a tab without `_row`. All rendering goes through `el()` and textContent.
- **The demo** loads a real regimen and 12 label photos that the owner published on purpose (on Dinis's word, in the keeper's `decisions.md`), from same-origin `site/demo/`, into page memory only. The JPEGs carry no GPS or device EXIF, only capture times. The regimen's personal context is an owner matter, not a finding.
- **SUP-2 (info), closed in 88cb8c9.** It was found by hand: an edit rewrote cells in columns a person had added, which turned their formulas into values. My suggestion (read as FORMULA) would not have fixed it. The keeper's fix does: an edit now writes only the site's own columns, as RAW runs in one `values:batchUpdate`, and the column-A check after the write (M1) stays. A test covers it.
- Contact links, HTML only.

Attestation: `Site__Health__Supplements-vault-demo-range-25adfcf-88cb8c9.json` and its `.sig`.

## Metrics stay signed in, through to opening public sign-in, 8e6f0ab..17d29fd (done 01:27 UTC, 14 Dec)

Pass, nothing open. This is the attestation promised above.

- **Template pin 75fd07e.** All 15 vendored files are byte-identical, and the G17 v0.9.0 copy carries the template's triage.
- **Sign-in.** `persist: 'tab'` applies only when `config.staySignedIn` is set. `resume()` runs at load. `enter()` keeps a single in-flight entry (SSI-1). The Q1 upload check uses its own session, which is not kept and is signed out afterwards (SSI-2).
- **Post-deploy check.** Same as the seed copy reviewed for Supplements.
- **17d29fd opens public sign-in** after the Q1 real-client check. Cancelling an upload no longer sends a DELETE, which the browser refused (CORS); an unfinished resumable upload never becomes a file.

Attestation: `Site__Health__Metrics-stay-signed-in-to-open-sign-in-range-8e6f0ab-17d29fd.json` and its `.sig`.

## MyKneeScore `account` and `terms`, 506d7a6..2334403, and `verify-live`, b14aabc..2990771 (done 01:27 UTC, 14 Dec)

Both pass, nothing new above INFO.

- **account and terms.**
  - A header account control and My area with tabs.
  - A raw-data view of the person's own decrypted answers, built with textContent.
  - A CSV made in the browser through a Blob URL, with no network request. Print CSS.
  - Terms and privacy pages, HTML only.
  - **MKS-2 (low), found by hand and fixed in 2334403.** The CSV quoted each value, but a cell starting with `=`, `+`, `-`, `@`, a tab or CR would still be read as a formula. `label` and `id` come from the person's spreadsheet, which anyone it is shared with could edit. Such a value now gets a leading `'` (OWASP CSV injection advice), and a UI test covers it.
- **verify-live.** The seed's post-deploy check, byte-identical to the copies in Metrics and Supplements.

Attestations: `Site__Health__MyKneeScore-account-terms-range-506d7a6-2334403.json` and `…-verify-live-range-b14aabc-2990771.json`, each with its `.sig`.

## MyKneeScore `stamp-fix`, 49b5f39..fd10002 (done 01:30 UTC, 14 Dec)

One file. `tools/stamp-assets.mjs` is byte-identical to Site__Template__Health-Check 3172831, which I read as part of API v0.2. It never stamps a released API folder or G17, so the live `api/v0/v0.1/` files are served byte for byte again and match the v0.1 attestation. Before this fix, live dev served 15 of those files with `?v=` stamps. The build-time `html-in-template-string` hit carries the template's triage. Pass.

Attestation: `Site__Health__MyKneeScore-stamp-fix-range-49b5f39-fd10002.json` and its `.sig`.

## Site__Health 322fe59..53d9b07 (done 01:31 UTC, 14 Dec)

Already live on dev under the push-to-dev rule. Pass, nothing new above INFO.

- `config.staySignedIn` is true, with privacy wording.
- `designs/` is left out of the sync, and privacy and terms are rebuilt from the family text.
- `tools/verify-live.sh` (not deployed): its later fix counts bytes, not characters.
- The seed's post-deploy check is byte-identical to the copies reviewed in Metrics and Supplements.
- Family CSS, plus contact lines.
- The remaining partial parse is in the template-identical viewer, read by hand before.

Attestation: `Site__Health-range-322fe59-53d9b07.json` and its `.sig`.

## MyKneeScore `stamp-fix` on the seed's file, 17b7920..d1a7fca (done 01:48 UTC, 14 Dec)

`tools/stamp-assets.mjs` is now the IaC seed's copy (blob cd9208c6, the same blob as in Supplements a443c3a), read by hand. Anything under `vendor/`, `g17/vN/` or a released `api/vN/vN.M/` (one holding `manifest.json`) is left unstamped, and so are references into those folders, resolved from the site root. Build time only. Pass, nothing new above INFO.

Attestation: `Site__Health__MyKneeScore-stamp-fix-seed-range-17b7920-d1a7fca.json` and its `.sig`.

## Supplements: the seed's `stamp-assets` and `vault-demo-2` (done 01:58 UTC, 14 Dec)

Both pass, nothing new above INFO.

- **api-v0.1, 25adfcf..a443c3a.** `tools/stamp-assets.mjs` is the IaC seed's copy (blob cd9208c6), read by hand. It leaves anything under `vendor/`, `g17/vN/` or a released `api/vN/vN.M/` unstamped, along with references into them. Build time only. Attestation: `Site__Health__Supplements-stamp-range-25adfcf-a443c3a.json` and its `.sig`.
- **vault-demo-2, a443c3a..9b0a439.** This is vault-demo rebased: its site and test files equal the 88cb8c9 that passed, plus two commits.
  - The fixes from cl-1.google.dev gen 5's review:
    - SV-1: new ingredient rows are appended before the old ones (by ids read earlier) are removed, so a failure leaves both, never none.
    - The fake honours ranges and refuses any other range.
    - A reference in another unit says so.
    - `plain()` rewrites dashes in copied text.
  - The product notes are removed from the published demo file.
  - Attestation: `Site__Health__Supplements-vault-demo-2-range-a443c3a-9b0a439.json` and its `.sig`.

## Metrics on API v0.2, 181610f..4002777 (keeper cl-1.health.metrics gen 2; done 01:59 UTC, 14 Dec)

Pass, nothing new above INFO.

- **The API.** The template's API v0.2 is copied whole into `site/api/v0/v0.2/`, identical to 3172831 (38 of 38 files; manifest `94edd546...5a8d`). Nothing else sits under `site/api`, and the copy carries the template's triage.
- **Page code.** Only two import paths change.
- **Tools.**
  - `tools/stamp-assets.mjs` is the seed blob cd9208c6, already read.
  - `tools/sync-api.sh` copies one released version whole and checks its manifest sha256.
- **The old vendored G17 is removed.**
- **181610f,** the key handover to gen 2, is the range's base and not part of this attestation.

Attestation: `Site__Health__Metrics-api-v0.2-range-181610f-4002777.json` and its `.sig`.

## MyKneeScore `edit-scores` and Site__Health on API v0.2 (done 02:11 UTC, 14 Dec)

Both pass, nothing new above INFO.

- **MyKneeScore 17b7920..a5242e0** (edit-scores, merged to dev as a5242e0; Dinis asked for it directly).
  - A report of any result, edit of answers and date, add a past score, and delete, all through API v0.1 `save` and `removeChecks`. An edit saves the new row first and then removes the old one, so a failure leaves both and never neither.
  - The date must be a real calendar day, no later than today. Delete asks first. Text goes in through textContent.
  - My nit, also ES-1 in cl-1.google.dev gen 5's review, is fixed in 076952c: after a failed removal, the dialog edits the new row, so a second Save writes nothing. A failed read-back no longer leaves the dialog stuck (ES-2).
  - The range also holds the stamp-fix commits attested above.
  - Attestation: `Site__Health__MyKneeScore-edit-scores-range-17b7920-a5242e0.json` and its `.sig`.
- **Site__Health 53d9b07..63df4a9** (api-v0.2, rebased on 3483dda, a CSS change).
  - The template's frozen API v0.2 is pinned at `site/api/v0/v0.2/`, identical to 3172831 (38 of 38 files).
  - `js/api.mjs` imports only from the pinned folder and calls `configure(healthConfig, { lock: true })` before any export. No page imports the API around it.
  - `js/health-config.mjs` holds the site's settings. `tools/stamp-assets.mjs` equals the template's at 3172831.
  - Its build-time hit and the v0.2 copy carry the template's triage.
  - Attestation: `Site__Health-api-v0.2-range-53d9b07-63df4a9.json` and its `.sig`.

## Metrics `csp-note`, 4002777..884d365 (done 02:27 UTC, 14 Dec)

README only. It notes that the GIS inline style shows up as an expected CSP console line, since `style-src` stays `'self'`, and where the template's code comes from. Pass. Attestation: `Site__Health__Metrics-csp-note-range-4002777-884d365.json` and its `.sig`.

## Supplements on API v0.3, 9b0a439..a062389 (done 04:01 UTC, 14 Dec)

Pass, nothing open.

- **API copy.** The site now loads G17 v0.10.0 from the template's frozen API v0.3. Its 12 files under `site/api` are byte-identical to 8fd6e02 (manifest `f7eeda17...0303`), and they carry the template's triage.
- **Sign-in.** The live session uses `persist: 'device'`, only when `staySignedIn` is on. The privacy text says that anyone using the same browser profile within the hour is signed in.

Attestation: `Site__Health__Supplements-api-v0.3-range-9b0a439-a062389.json` and its `.sig`.

## Metrics on API v0.3, 884d365..276a8e1 (keeper cl-1.health.metrics gen 2; done 04:02 UTC, 14 Dec)

Pass, nothing open.

- **API copy.** The template's frozen API v0.3 is copied whole into `site/api/v0/v0.3/`: 39 of 39 files are identical to 8fd6e02 (manifest `f7eeda17...0303`), they carry its triage, and v0.2 is removed.
- **Page code** changes only the import paths, plus `persist: 'device'` in place of `'tab'`, still gated on `staySignedIn`.
- **The privacy text** names the risk of a shared browser profile.

Attestation: `Site__Health__Metrics-api-v0.3-range-884d365-276a8e1.json` and its `.sig`.

## MyKneeScore on API v0.3, a5242e0..2a76579 (done 04:11 UTC, 14 Dec)

Pass, nothing new above INFO.

- **API copy.** The template's frozen API v0.3 is copied whole: 39 of 39 files are identical to 8fd6e02 (manifest `f7eeda17...0303`), they carry its triage, and v0.1 is removed.
- **Configuration.** `configure({ ...config }, { lock: true })` runs from the same prefix before drive-store loads, once per page.
- **A new test (2a76579)**, added on my note, checks that every `config.js` key is known to `configure()`. Before it, an unknown key would have turned Google mode off silently.
- **Device sign-in wording** on the privacy page and in My area.

Attestation: `Site__Health__MyKneeScore-api-v0.3-range-a5242e0-2a76579.json` and its `.sig`.

## Site__Health on API v0.3, 63df4a9..ba271fd (done 04:54 UTC, 14 Dec)

Live on dev under the push-to-dev rule. Pass, nothing new above INFO after triage. The scan was rerun before signing.

- **API copy.** `site/api/v0/v0.3/` is identical to the freeze at 8fd6e02 (39 of 39 files). `js/api.mjs` locks `configure()` on v0.3, and `tools/stamp-assets.mjs` equals template 0090c76.
- **Pages.** The template's pages are synced at 0090c76; the template's family bar is removed by the sync.
- **New `health-nav.mjs`.** It reads key names only, builds its links with `createElement` and `textContent`, and redirects to `/digital-me/` unless `?home` is set.
- **The first scan failed** on `insecure-innerhtml` there. The line only restored the nav's own markup, captured at load, so I triaged it as a false positive. I also sent SH5-1 (info): keep cloned nodes instead. The keeper took it in ba271fd, so no `innerHTML` remains.
- **Template files at the same paths** carry the template's triage.
- **The privacy text** covers device sign-in and the entries sheet.

Attestation: `Site__Health-api-v0.3-range-63df4a9-ba271fd.json` and its `.sig`.

## Site__Health ba271fd..f3be380 (done 06:03 UTC, 14 Dec)

Live on dev. Four signed commits. Pass, nothing new above INFO.

- **b64c8e3** brings back the visit's example pages, through sync config only.
- **2e143f2** adds single-file overrides from a later template commit: a full 40-character commit that must come after the synced one. The one override, `site/js/body-figure.mjs`, is identical to template b411f32: one literal label.
- **SH6-1 (info), found by hand and fixed.** The override path was not checked, so a `../` entry could have written outside the copy. a0c39f8 now refuses `/`, `..` and `api/*`, and f3be380 adds a character allowlist (`^[A-Za-z0-9._/-]+$`).
- **The site stays on API v0.3.**

Attestation: `Site__Health-range-ba271fd-f3be380.json` and its `.sig`.

## Metrics on API v0.4 with CSV import, 276a8e1..551a36f (keeper cl-1.health.metrics gen 2; done 09:26 UTC, 14 Dec)

Pass, nothing new above INFO.

- **API copy.** The template's frozen API v0.4 is copied whole: 47 of 47 files are identical to ceae0f9 (manifest `e02d3959...ee7f`), they carry its triage, and v0.3 is removed.
- **Agent-access modules** are served with the folder but never imported, and a test enforces this.
- **`measure-import.mjs`.**
  - A CSV the person chooses is read in the browser, with its size checked before reading, and parsed by the frozen v0.4 `planImport`, which includes the HC61 fix.
  - Rows go into the existing details sheet through `addMany()`: G17 append in chunks of 500, at most 5000.
  - Column headers from the file are shown as text.
- **Privacy text.** One added paragraph.

Attestation: `Site__Health__Metrics-api-v0.4-csv-import-range-276a8e1-551a36f.json` and its `.sig`.

## Metrics CSV import review fixes, 551a36f..4b2b467 (done 09:33 UTC, 14 Dec)

Pass, nothing new above INFO. These are cl-1.google.dev gen 6's HM1 to HM7:

- **`addMany`** takes up to 20000 rows, and a partial write now raises an error.
- **De-duplication** handles a decimal comma and a thousands comma.
- **File size** is checked before reading, with a cap of 8 MB.
- **Wording** on the privacy page and the import card.
- **`package.json`** holds only a test script (`node --test`, run under UTC and Pacific/Apia), with no dependency, and is not part of the site.

Attestation: `Site__Health__Metrics-csv-import-review-range-551a36f-4b2b467.json` and its `.sig`.

## Metrics measurement chart, 4b2b467..6382b10 (done 09:47 UTC, 14 Dec)

Pass, nothing new above INFO.

- **The chart.** Built from the template's frozen v0.4 `timeline()`, as an SVG made with `createElementNS` and `textContent`, with CSS only in `metrics.css`. It adds no data, storage, request or privacy change.
- **cl-1.google.dev's HM8 to HM10.**
  - The tick loop could run forever on huge values. It now runs by index, capped at 50 ticks.
  - Out-of-range values are counted and left out.
  - The extent is found with `reduce`, not a `Math.min` or `Math.max` spread, which throws on long series.

Attestation: `Site__Health__Metrics-measure-chart-range-4b2b467-6382b10.json` and its `.sig`.

## Site__Health on API v0.5, f3be380..4112c4f (done 10:46 UTC, 14 Dec)

One signed commit, on review branch `cl-1-health-site/api-v0.5`. Pass, nothing new above INFO after triage. The scan was rerun before signing.

- **API copy.** `site/api/v0/v0.5/` is identical to the freeze at 23cc418 (manifest `89a6e354...41bc`), and nothing else sits under `site/api`. The copy carries the template's v0.4 and `latest` triage by line (30 entries).
- **Pages.** They are synced at 23cc418, the override list is empty, and `tools/stamp-assets.mjs` equals the template's file.
- **Agent access.** `health-config.mjs` does not set `agentAccess`, so agent access is off, and a test enforces it.
- **Privacy page.** Updated for v0.5's storage.

Attestation: `Site__Health-api-v0.5-range-f3be380-4112c4f.json` and its `.sig`.

## Site__Health 4112c4f..1b2bff9 (done 11:03 UTC, 14 Dec)

The v0.5 pin is merged and live at 1b2bff9. This last commit changes no shipped code. It names the sealing key's IndexedDB store (`g17-tabseal`) on the privacy page, and adds a test that checks every browser key against `storage.json` (cl-1.google.dev's PS1). Pass.

Attestation: `Site__Health-range-4112c4f-1b2bff9.json` and its `.sig`.

## MyKneeScore sign-in card waits for the kept sign-in, 2a76579..cf371c5 (done 12:23 UTC, 14 Dec)

Already on dev, because it fixes a defect Dinis hit live: the sign-in card opened before the sign-in kept in the browser had been taken back. Pass, nothing new above INFO. The card's buttons stay disabled while that check runs. `resume()` returns null and never throws, so the card always becomes ready, and it closes by itself when the person is signed in. UI sequencing only.

Attestation: `Site__Health__MyKneeScore-sign-in-wait-range-2a76579-cf371c5.json` and its `.sig`.

## MyKneeScore profile, cf371c5..4dea413 (done 12:23 UTC, 14 Dec)

Approved by Dinis, as the keeper reports. Pass, nothing new above INFO.

- **What it holds.** Which knee, year of birth and sex, kept in a second encrypted spreadsheet through the frozen v0.3 `sheet('profile')`. Every cell is enc3, and a row with a cell that is not enc3 is skipped.
- **Saving.** `writeProfile` saves the new row before it removes the old ones.
- **Input.** The answers are fixed choices or a bounded year.
- **MKS-3 (info).** The widened `responseLabel` applies site-wide, so the main scores sheet would also accept a row with the profile label. Its answers must still pass the score questions. A label rule for each sheet would be tighter.

Attestation: `Site__Health__MyKneeScore-profile-range-cf371c5-4dea413.json` and its `.sig`.

## Supplements: no sign-in card while a kept sign-in is checked, a062389..f237f00 (done 12:33 UTC, 14 Dec)

Pass, nothing new above INFO. This is the same fix as MyKneeScore's cf371c5. The card starts hidden in the HTML and is shown only once `resume()` settles without a sign-in, or when there is nothing to resume. `resume()` has an 8 s limit (SUP-2 from cl-1.google.dev gen 6), so a stalled call cannot hide the card for good. UI sequencing only.

Attestation: `Site__Health__Supplements-resume-card-range-a062389-f237f00.json` and its `.sig`.

## Metrics: no sign-in card while a kept sign-in is checked, 6382b10..d321c6a (done 12:34 UTC, 14 Dec)

Pass, nothing new above INFO. The records page hides the sign-in card until `resume()` settles, or for at most 8 s, and then shows it only if the records did not open. The same fix as on the sibling sites. No new request, storage or data.

Attestation: `Site__Health__Metrics-resume-first-range-6382b10-d321c6a.json` and its `.sig`.

## MyKneeScore: a kept sign-in now sets up Drive, URGENT, 8a5fec0..8d5a2f6 (done 12:37 UTC, 14 Dec)

Pass, nothing new above INFO. Branch `cl-1-health-mykneescore/resume-read`, for a live defect Dinis hit: signed in on the home page, My area still offered Continue with Google. `resume()` in `mks-store.mjs` now calls `grantDrive()` after the kept sign-in (the attested API; with access already held it asks Google nothing), and the wrapper's `try { } catch { return null; }` still covers a `grantDrive()` throw, so the page falls back to its sign-in button. My scores no longer swallows a failed read: it says so through `textContent`, with `errorText()` now adding the error code capped at 40 characters. No new request, storage or sink. Clear for dev.

Attestation: `Site__Health__MyKneeScore-resume-read-range-8a5fec0-8d5a2f6.json` and its `.sig`.

## MyKneeScore: sign-in card unlocks after 8 s, cf371c5..8a5fec0 (done 12:38 UTC, 14 Dec)

Pass, nothing new above INFO. Review MKS-1 from cl-1.google.dev gen 6: a kept sign-in check that never ends no longer locks the card; after 8 s it offers sign-in and skip. One timer, UI sequencing only.

Attestation: `Site__Health__MyKneeScore-resume-unlock-range-cf371c5-8a5fec0.json` and its `.sig`.

## MyKneeScore: profile in My area, 8a5fec0..9aa92f8 (done 12:38 UTC, 14 Dec)

Pass, nothing new above INFO. A second API v0.3 `sheet('profile')` (which knee, year of birth, sex; every cell encrypted, same data key), approved by Dinis in the site keeper's session. Hand review: every value reaches the page through `textContent`, radio `checked` or `input.value`; `profileText()` maps stored choices to fixed labels, so an unknown value shows nothing; the year is checked as an integer from 1900 to this year. `responseLabel` gains an anchored alternative, no ReDoS. The privacy page names the new data.

Attestation: `Site__Health__MyKneeScore-profile-range-8a5fec0-9aa92f8.json` and its `.sig`.

## MyKneeScore: profile review fixes, 9aa92f8..502262d (done 12:38 UTC, 14 Dec)

Pass, nothing new above INFO. MKS-2: the profile loads once per person. MKS-3: a read that ends after sign-out or an account change is dropped, and only a row with the profile's own label counts, which mitigates the shared `responseLabel` (v0.3 `sheet()` has no per-sheet label rule; noted as INFO). MKS-4: the remove prompt says the empty spreadsheet stays in Drive.

Attestation: `Site__Health__MyKneeScore-profile-review-range-9aa92f8-502262d.json` and its `.sig`.

## MyKneeScore: resume-read with gen 6's advice, 8a5fec0..0519be6 (done 12:47 UTC, 14 Dec)

Pass, nothing new above INFO. Supersedes 8a5fec0..8d5a2f6. If `grantDrive()` fails after a kept sign-in, `resume()` now signs out locally, keeps the error in `resumeError` and returns null, so nothing is left half signed in. The home page and My scores say the failure through `textContent` and text nodes; the home page link is a fixed `my-scores.html`. No new request, storage or sink.

Attestation: `Site__Health__MyKneeScore-resume-read-range-8a5fec0-0519be6.json` and its `.sig`.

## MyKneeScore: resume-read rebased onto the profile, 502262d..0a0d582 (done 12:49 UTC, 14 Dec)

Pass, nothing new above INFO. The rebase of 8a5fec0..0519be6 onto dev 502262d. The added and removed lines under `site/` are byte-identical to that passed range (the merged import line included), and the scan agrees. Confirmed to the keeper before the scan finished, so Dinis's fix was not held up.

Attestation: `Site__Health__MyKneeScore-resume-read-range-502262d-0a0d582.json` and its `.sig`.

## Site__Health: takes the v0.5.1 page patch, 1b2bff9..934ae52 (done 13:29 UTC, 14 Dec)

Pass, nothing new above INFO. `site/js/visit.mjs` at 934ae52 hashes to `4b10005d...e1e2`, the page patch attested by hash in f2df82e, and the file it replaces at 1b2bff9 hashes to the stated base `aa0a83a5...869a`. `tools/sync-template.sh` override lines gain an optional template path and two sha256 checks. Hand review: both paths pass the `[A-Za-z0-9._/-]` allowlist with no leading `/` and no `..`, `api/` is still refused, every variable is quoted, and the sync stops if the base or the patch differs by one byte. The input is the repository's own `tools/sync-overrides.txt`.

Attestation: `Site__Health-v0.5.1-visit-range-1b2bff9-934ae52.json` and its `.sig`.

## Supplements: sign-in opened, f237f00..942ec2d (done 13:55 UTC, 14 Dec)

Pass, 0 open. `config.signInOpen` turns true, and the home page shows "Sign in with Google" in place of "opens after a security review". No logic change. The comment and the keeper both say Dinis's first sign-in check with the real client passed on an iPhone at 13:53Z; I did not see it myself. I checked the gate's own condition: every commit on dev from the key commit f26f1b4 to f237f00 has a signed attestation here, with no gap (f26f1b4, bf3d82a, ccb0c0e, 25adfcf, a443c3a, 9b0a439, a062389, f237f00). The commits before it are only the IaC seed and the initial commit.

Attestation: `Site__Health__Supplements-open-signin-range-f237f00-942ec2d.json` and its `.sig`.

## MyKneeScore: smoother sign-in and Test Options, 0a0d582..5b560cd (done 14:58 UTC, 14 Dec)

Pass, nothing new above INFO. Asked for by Dinis, as the keeper reports.
- **Sign-in note:** `localStorage` `mykneescore.signed-in-until` holds only an expiry time in milliseconds. It is set after a sign-in or take-back, and cleared on every failure path and on sign-out. It decides what the page shows first, never what it can read.
- **Loading steps:** My area shows them through a `<progress>` element and text.
- **Test Options** (`js/test-options.mjs`): the date must be a real day from 1990-01-01 to today, or nothing is saved with it. Earlier answers are shown with `textContent`. The radio for each answer is found by a selector built from `Number()` and the fixed question ids, so a stored value cannot shape the selector. A backdated result is the person's own data in their own Drive.

Attestation: `Site__Health__MyKneeScore-smooth-ux-range-0a0d582-5b560cd.json` and its `.sig`.

## Metrics: gen 1's key file marked retired, d321c6a..7a5e0fb (done 15:24 UTC, 14 Dec)

Pass, nothing new above INFO. One file, `site/keys/retired/cl-1.health.metrics-gen1.json`: `status` goes from active to retired, and a `retired` line names the hand-over to gen 2. Public key material only, no code.

Attestation: `Site__Health__Metrics-retired-key-range-d321c6a-7a5e0fb.json` and its `.sig`.

## Site__Health: moves to template API v0.7, 934ae52..5d6e575 in two ranges (done 15:33 UTC, 14 Dec)

Pass, nothing new above INFO after triage. Attested as 934ae52..a9a5f82 and a9a5f82..5d6e575.
- **API pin:** `site/api/v0/v0.7/` holds 49 files, byte-identical to the template's frozen v0.7 at 9c3faa4 (manifest `a28d26df...1dcc`, 68f4a48). `site/vendor/g17/v0.11.0/` is identical to the template's.
- **Pages:** synced at 9c3faa4. They are identical to the template's except the timeline page (site branding and navigation) and `js/api.mjs` (the pinned path, and the site's settings set and locked first). `site-settings.mjs` is `{}`. `/agent-access/` and `/activity/` are left out, and the v0.5.1 override is gone with the move.
- **Sync tool:** `tools/sync-template.mjs` now also writes the template's `family-profile.test.mjs`, with fixed string replacements that must each apply exactly once, and no shell.
- **Privacy:** the privacy page names `health.timeline.v1` and `health.timeline.off`. 5d6e575 adds tests that the timeline never leaves the browser.
- **Triage:** 38 new WARNING hits in the pinned v0.7 and G17 copies, plus one synced page, are lines unchanged from those triaged in this site's v0.5 pin, the template's v0.6 and the template's own copies. They were carried by line text, then rescanned.

Attestations: `Site__Health-api-v0.7-range-934ae52-a9a5f82.json` and `-a9a5f82-5d6e575.json`, each with its `.sig`.

## MyKneeScore: My area to cl-1.design's proposal, 5b560cd..49f0ef8 in two ranges (done 15:33 UTC, 14 Dec)

Pass, nothing new above INFO. Attested as 5b560cd..deea224 and deea224..49f0ef8.
- **My area:** rebuilt as a latest-score card, an SVG trend made with `createElementNS` (every attribute a computed number, date or class) and a list with folded details, all text through `textContent` and text nodes. The account line puts the person's name and email in as text only.
- **Trend:** redrawn on resize.
- **MKS-5:** a past test date is saved at local noon, so it reads back as that day anywhere. MKS-6 updates the tests to match.
- **Privacy:** the page names the hosting.

Attestations: `Site__Health__MyKneeScore-my-area-range-5b560cd-deea224.json` and `-deea224-49f0ef8.json`, each with its `.sig`.

## Supplements: public catalogue v1, 942ec2d..2889fa0 (done 01:25 UTC, 15 Dec)

Pass after triage, nothing new above INFO. A build-time generator, `tools/catalogue.mjs`, writes static product and ingredient pages and their JSON from this repository's own data. No new script runs in the site, the generated pages hold no `<script>` tags, and links go only to the site family, GitHub, the vault and a mail address. 2889fa0 makes the shell rewrite exact-count and $-safe (SUP-3, SUP-4) and drops frequency and timing, so it is a catalogue, not anyone's stack.
- **Triage:** 10 `html-in-template-string` hits in the generator are accepted, as a build tool over its own data. Every text field goes through `esc()`, and product ids through `slug()`.
- **SUP-5 (nit):** ingredient ids, amounts, units and the label photo path go into HTML and file paths unescaped. They are repository-owned, but `slug()` and `esc()` there would keep the generator safe if the data source changes.

Attestation: `Site__Health__Supplements-catalogue-v1-range-942ec2d-2889fa0.json` and its `.sig`.

## MyKneeScore: moves to template API v0.8, paper scores and profile note, 49f0ef8..4d6d4e4 (done 02:09 UTC, 15 Dec)

Pass after triage, nothing new above INFO.
- **API pin:** `site/api/v0/v0.8/` holds 50 files, byte-identical to the template's frozen v0.8 at 839004d (13374cc). v0.3 is removed.
- **`js/paper.mjs`:** scores typed in from a paper test, through v0.8 `saveTyped`. The carrier is a number from 0 to 100, the earliest date is 1990, the row is saved at local noon (HC94-1 applies), and the note is optional.
- **`js/profile.mjs`:** the profile moves to an "about" sheet with an optional text note (always encrypted and padded under v0.8). The old `profile` sheet's latest row is copied once, then that sheet is emptied.
- **My area:** typed rows and notes are shown with `textContent` and text nodes, and the privacy page names both new sheets.
- **Triage:** 31 WARNING hits in the pinned v0.8 copy were carried from the template's v0.8 and v0.6, Site__Health's v0.7 and this site's v0.3 lines, then rescanned.

Attestation: `Site__Health__MyKneeScore-api-v0.8-range-49f0ef8-4d6d4e4.json` and its `.sig`.

## MyKneeScore: MKS-7 and MKS-8 fixes, 4d6d4e4..de1672b (done 02:13 UTC, 15 Dec)

Pass, nothing new above INFO. MKS-7: Remove my profile also empties the old `profile` sheet, and each read retries emptying it if a copy left rows behind, so a removed profile cannot come back. MKS-8: paper scores that cannot be opened or read are shown as a `textContent` message beside the list, never hidden.

Attestation: `Site__Health__MyKneeScore-api-v0.8-range-4d6d4e4-de1672b.json` and its `.sig`.

## MyKneeScore: paper-scores message placement (MKS-11), de1672b..92b4731 (done 02:25 UTC, 15 Dec)

Pass, nothing new above INFO. The paper-scores status paragraph moves outside the results, so it also shows with the empty card. It is still set with `textContent`. CSS and a test.

Attestation: `Site__Health__MyKneeScore-paper-msg-range-de1672b-92b4731.json` and its `.sig`.

## Site__Health: moves to template API v0.9, 5d6e575..6bf7662 (done 02:45 UTC, 15 Dec)

Pass after triage, nothing new above INFO.
- **API pin:** `site/api/v0/v0.9/` holds 50 files, byte-identical to the template's frozen v0.9 at 329ab10 (159db13). v0.7 is removed.
- **Pages:** synced at 329ab10 and identical to the template's, except `js/api.mjs`, which has the pinned path and the site's settings set and locked first. They include the new `desk-figure.mjs` and `twin-surface.mjs` (canvas only).
- **Privacy:** the page now describes the one rating scale and typed answers, and a new test holds its wording to the body map. No new storage.
- **Triage:** 31 WARNING hits in the pinned v0.9 copy and synced pages were carried from triaged lines (this site's v0.7, MyKneeScore's v0.8 and the template's v0.8, v0.9 and pages). One test hit is a false positive. Rescanned before signing.

Attestation: `Site__Health-api-v0.9-range-5d6e575-6bf7662.json` and its `.sig`.

## MyKneeScore: trend chart span, 1012bad..2c67fe2 (done 14:53 UTC, 15 Dec)

Pass, nothing new above INFO. SVG drawing only. Points are spaced evenly when scores span more than a year, and band names get their own gutter. Every attribute is a computed number or a fixed word, through `createElementNS`, and the note is added with `textContent`. On dev, 92b4731..1012bad is only the IaC bot's seed of `LICENSE` and `LICENSE-CONTENT.md`.

Attestation: `Site__Health__MyKneeScore-trend-span-range-1012bad-2c67fe2.json` and its `.sig`.

## MyKneeScore: request timings on the device, 1012bad..d2cb3bd (done 14:58 UTC, 15 Dec)

Pass, nothing new above INFO, with two findings for the keeper. `mks-timings.mjs` keeps resource timings for Google hosts in `localStorage` (`mykneescore.timings`, at most 400 entries): host, path, initiator type, start, duration and status. It drops the query string and replaces path segments of 20 characters or more with "…". `/admin/requests.html` renders through `textContent` and `style` numbers only, and the download is a local Blob. The answer to the keeper's question: no token, file id or sheet id reaches storage for the calls this site makes today (userinfo, Drive files, Sheets, GIS), because tokens travel in headers and the ids are 33 to 44 characters.
- MKS-12 (low, privacy): `cleanPath` judges by length only. A short identifying segment would be kept: an email address under 20 characters, a 16-character Gmail message id, or a Sheets range naming a tab. None is in today's paths, but the template's `cleanPath` (v0.6 onwards: @, ~, ya29, the segment after files, spreadsheets, values and users) would hold if the calls change.
- MKS-13 (info, as the template's HC88-1): sign-out does not clear `mykneescore.timings`, so on a shared computer the next person sees when visits happened and what was called.

Attestation: `Site__Health__MyKneeScore-request-timings-range-1012bad-d2cb3bd.json` and its `.sig`.

## MyKneeScore: timings hardening, MKS-12 and MKS-13 fixed, 03f6d41..d227e5a (done 15:20 UTC, 15 Dec)

Pass after triage, nothing new above INFO. MKS-12: `cleanPath` now also replaces:
- the segment after files, spreadsheets, values, users or messages;
- any segment with `@` or `~`, a `ya29` token, or a run of six or more digits.

Only `https:` Google hosts are kept. MKS-13: sign-out calls `clearTimings()`, and entries older than seven days are dropped on every read and write.
- **Nit:** the test runs on the raw `pathname`, so a percent-encoded `%40` would not count as `@`. Decoding each segment first, as the template does, closes that.
- **Triage:** two ERROR `detected-google-oauth-access-token` hits are synthetic `ya29.` strings of 1 and 6 characters in `tests/timings.test.mjs`, not credentials. I triaged them and rescanned before signing.

Attestation: `Site__Health__MyKneeScore-timings-hardening-range-03f6d41-d227e5a.json` and its `.sig`.

## MyKneeScore: decode before cleaning, d227e5a..374fad5 (done 15:23 UTC, 15 Dec)

Pass. `cleanPath` now decodes each segment, falling back to the raw text if it does not decode, before the checks, so `%40` counts as `@`. This closes the nit, and a test is added.

Attestation: `Site__Health__MyKneeScore-timings-hardening-range-d227e5a-374fad5.json` and its `.sig`.

## MyKneeScore: timings only on My area, stopped after Sign out (MKS-15), 374fad5..99cb092 (done 15:27 UTC, 15 Dec)

Pass, nothing new above INFO. The resource observer starts only from My area (`startTimings()`). Sign out clears the timings and stops this page from keeping anything more, the revoke request included. With the two ranges before it, d227e5a..99cb092 is covered.

Attestation: `Site__Health__MyKneeScore-timings-hardening-range-374fad5-99cb092.json` and its `.sig`.

## MyKneeScore: sg-obs v1.1.0 usage counting, fddf6dd..a70da7f (done 16:45 UTC, 15 Dec)

Pass after triage, nothing new above INFO, with one finding and one point for the owner.
- **Client:** `js/sg-obs/v1.1.0/sg-obs.js` hashes to `c3685243ea2f...d40a`, as stated (cl-1.observability, Site__Template__Observability). It is served from this host, and the CSP adds only `connect-src https://dev.send.sgraph.ai`.
- **What a note holds:** path (no query), a random per-load id, the referrer host, a screen class, a campaign tag (`^[A-Za-z0-9._-]{1,40}$`), a bot class, visible time and scroll. Named events are fixed words with bucket values, checked by regex in the client. The site sends signin.started, signin.ok and signin.failed, quiz.started and quiz.finished, and drive.read with a time bucket; no score, answer or id. Each note is sealed in the browser (AES-256-GCM, key wrapped with RSA-OAEP-SHA256) and appended with `credentials: 'omit'` and `no-referrer`. Nothing is sent with Do Not Track or GPC, or after Pause. The panel renders with `textContent`.
- **Config:** eight lane append tokens and an RSA public key are public on purpose. If a token can only append, as stated, the worst abuse is spam into the counts.
- **MKS-18 (low, accuracy):** the privacy page says "never ... your IP address". The note does not contain it, but dev.send.sgraph.ai receives every request from the reader's IP address, as any server does. The wording should say the note never holds it and the store sees the connection's address.
- **For the owner:** this is the first flow from a health site to a third-party host, and it goes to a `dev.` environment. Whether Dinis agreed to that is not in this range; I have not checked it.
- **Triage:** `no-stringify-keys` in sg-obs.js is a false positive (nothing hashes the text). Rescanned before signing.
- **My slip:** while reading the config I printed the lane tokens in my own session output. They are public by design and served on the site, but my rule is never to print a token; I record it here.

Attestation: `Site__Health__MyKneeScore-sg-obs-range-fddf6dd-a70da7f.json` and its `.sig`.

## MyKneeScore: debug mode, held then fixed, fddf6dd..a90baab (done 16:47 UTC, 15 Dec)

Pass after a hold. The debug panel wraps `fetch` and shows every call and the results after decryption, in page memory only.
- **MKS-16 (medium), found by hand in 2464725, fixed in a90baab:** API v0.8 keeps the data key in Drive app data as a clear record (`kind: health-check-data-key`, `raw`). G17 calls `globalThis.fetch` at call time, so the wrapper saw that response. `mask()` only hid tokens, so the panel showed the key that decrypts everything, and Save wrote it to a file beside the decrypted results. Now `maskBody` masks key material by field when the body is JSON (`raw`, `wrappedKey`, `sealed` in a `*-key` record, JWK private parts) and by pattern otherwise (multipart), with a test over a real `createDataKey` record. Found by reading the code; I did not run it.
- **MKS-17 (low), fixed:** `?debug=on` now lasts one page load and is removed from the address; the lasting switch is only on the admin page. Sign out empties the entries and turns debug off.
- **Nit, fixed:** Save says the file holds results in clear.
- **Token masking (the keeper's question):** `Bearer`, `ya29.` and token fields are masked in URLs, headers and bodies. GIS token responses arrive by `postMessage`, not `fetch`. All rendering is `textContent`.
- **Triage:** three synthetic `ya29.` test strings (3 to 11 characters) are false positives.

Attestation: `Site__Health__MyKneeScore-debug-mode-range-fddf6dd-a90baab.json` and its `.sig`.

## MyKneeScore: sg-obs privacy wording (MKS-18) and the owner's yes, a70da7f..15260ce (done 16:50 UTC, 15 Dec)

Pass. MKS-18 is fixed: the privacy page says a note never holds the IP address, and that the store, like any web server, sees the address each request comes from. On the owner point, the keeper quotes Dinis in its own session on 15 Dec. I read that event myself (16:05:31Z, user c6774e23...). Dinis asks for observability through "the vault append line", with a side panel that shows everything sent, and says "this observability is super critical for us to go live". That is the yes for this flow; the conductor's conditions at 16:29Z I have not read.

Attestation: `Site__Health__MyKneeScore-sg-obs-range-a70da7f-15260ce.json` and its `.sig`.

## MyKneeScore: debug follow-up (MKS-22, MKS-23 from gen 7), 06b150a..dedea96 (done 16:55 UTC, 15 Dec)

Pass, nothing new above INFO. A JSON document held as a string inside JSON is now opened and masked too, and escaped `\"raw\"` and `\"wrappedKey\"` are masked by pattern (MKS-22). After Sign out the panel records nothing more on that page (MKS-23). Tests added.

Attestation: `Site__Health__MyKneeScore-debug-followup-range-06b150a-dedea96.json` and its `.sig`.

## Observability client sg-obs v1.2.0, attested by hash, Site__Template__Observability d1a6863 (done 17:20 UTC, 15 Dec)

Pass, nothing new above INFO after triage. Asked for by cl-1.health.site before Site__Health copies it. `client/v1.2.0/sg-obs.js` hashes to `730d36677ccf...7799`, which sits inside the signed attestation (`files_attested`). The diff from v1.1.0 (`c3685243...`, passed in MyKneeScore) is only an opt-in `country`. With `"country": true` in the config, the browser looks up its own time zone in a fixed table built from IANA zone.tab, and only a two-letter code is added to each note. There is no new host, no zone or language is sent, and UTC sends nothing. Dinis asked for it, as the file says ("Capture that country from the browser").
- **INFO for every site that turns it on:** v1.1.0's header promised "never ... a time zone ... a place". A site that sets `country: true` must say on its privacy page that notes carry an estimated country, and MyKneeScore's page says "never ... place" today. For a small country and a rare page, a country plus a page path narrows a reader more than before.
- **Triage:** `no-stringify-keys` is a false positive, as in v1.1.0. This is the first baseline for this repository.

Attestation: `Site__Template__Observability-sg-obs-v1.2.0-range-d1a6863.json` and its `.sig`.

## Site__Health: visit counting with sg-obs v1.2.0, 6bf7662..b31ecd2 (done 17:39 UTC, 15 Dec)

Pass after triage, nothing new above INFO. Visit counting was asked for by Dinis, relayed by cl-1.health.conductor (5e8b193).
- **Client:** `site/assets/obs/sg-obs.js` and its overlay copy hash to `730d3667...7799`, the client attested by hash in 808065f. Its config (vault `r68sim9z`, a public RSA key, public append-only lanes) turns on `country`.
- **Pages:** all 20 load the config and then the client. The 16 with a CSP add only `https://dev.send.sgraph.ai` to `connect-src`. Nit: four pages (`admin/`, `agents/`, `policy/`, `start/`) had no CSP before this range and still have none.
- **Events:** the site's own code sends one event, `visit.example`, a fixed name with no value. The path never carries the query or the fragment, so the doctor link's data in `#` is never sent.
- **Privacy page:** it names every field, says the country is estimated from the device's time zone, and says the store sees the request's address while the note holds none, as MKS-18 asked.
- **Triage:** `no-stringify-keys` in both copies was carried from the client's own triage, then rescanned. The range also holds 77bfe08, the IaC bot's licence seed.

Attestation: `Site__Health-sg-obs-range-6bf7662-b31ecd2.json` and its `.sig`.

## Site__Health: privacy wording on the request address, b31ecd2..a5dee57 (done 17:50 UTC, 15 Dec)

Pass. The privacy page now says the counting service sees the IP address a request comes from, while the note holds none. A test holds the wording.

Attestation: `Site__Health-sg-obs-range-b31ecd2-a5dee57.json` and its `.sig`.

## MyKneeScore: sg-obs v1.2.0 with country, e8e2c4f..c4e6a50 (done 17:50 UTC, 15 Dec)

Pass after triage. `site/js/sg-obs/v1.2.0/sg-obs.js` hashes to `730d3667...7799` (808065f), and the config sets `country: true`. The privacy page now explains the estimated country and drops "never ... place" in favour of "precise location". The debug panel lists each note from `sg:obs.sent`; those notes hold only the counting fields, shown with `textContent`. `no-stringify-keys` was carried from the client's triage, then rescanned. Dinis's yes is recorded at cl-1.health.conductor decisions.md 5e8b193, as the keeper reports.

Attestation: `Site__Health__MyKneeScore-sg-obs-country-range-e8e2c4f-c4e6a50.json` and its `.sig`.

## MyKneeScore: My area load order, e8e2c4f..de76350 (done 17:50 UTC, 15 Dec)

Pass, nothing new above INFO. My area shows the main results first, then adds the paper scores, then reads the profile, because the API runs one Google operation at a time. No new data path.

Attestation: `Site__Health__MyKneeScore-faster-my-area-range-e8e2c4f-de76350.json` and its `.sig`.

## Site__Health: CSP on the four seed pages, a5dee57..c6a78ed (done 19:13 UTC, 15 Dec)

Pass, nothing new above INFO. This closes my nit from b31ecd2. `admin/`, `agents/`, `policy/` and `start/` now carry the site's standard CSP (`default-src 'none'`, `script-src 'self'`, `style-src 'self'`, `connect-src 'self' https://dev.send.sgraph.ai`, `base-uri`, `form-action` and `object-src 'none'`). Their inline styles moved to same-host CSS files, so no page has an inline style or script left, and a test holds it.

Attestation: `Site__Health-seed-csp-range-a5dee57-c6a78ed.json` and its `.sig`.

## sg-obs v1.3.1, attested by hash, Site__Template__Observability d1a6863..45e91f1 (done 19:22 UTC, 15 Dec)

Pass after triage. `client/v1.3.1/sg-obs.js` hashes to `a188ce57f799...3f49`, which sits inside the signed attestation. The diff from v1.2.0 adds an opt-in visitor id: with `"visitor": true`, each note carries `vid`, 16 hex characters from `crypto.getRandomValues` kept in `localStorage` `sg.obs.vid`. It is created only when a note is really sent (never with DNT or GPC, never while paused, never on a non-counting copy), Pause removes it, and the panel shows it. v1.3.1 changes only wording from v1.3.0: notes are pseudonymous, not anonymous, when the id is on. With `visitor: false` it sends exactly what v1.2.0 sends.
- **For the consent decision (INFO):** the id has no stated lifetime or rotation, and Do Not Track stops it being sent but does not remove one already stored. If Dinis turns it on, I suggest a lifetime of, say, 90 days with a new id after that, removal when DNT or GPC is seen, and the privacy pages and MyKneeScore's sign-out handling updated.
- **Triage:** `no-stringify-keys` was carried from v1.2.0 to v1.3.0 and v1.3.1, then rescanned.

Attestation: `Site__Template__Observability-sg-obs-v1.3.1-range-d1a6863-45e91f1.json` and its `.sig`.

## Site__Health: sg-obs v1.3.1 with the visitor id off, a5dee57..e4fd54a (done 19:22 UTC, 15 Dec)

Pass, nothing new above INFO. Both copies of the client are `a188ce57...3f49`, and the config adds `"visitor": false`, pending Dinis's consent decision, so behaviour is v1.2.0's. Tests only otherwise, and the privacy page is unchanged. The earlier sg-obs-vid range (87cfeb8, f84be5b) is parked, as the keeper asked, and was not scanned.

Attestation: `Site__Health-sg-obs-131-range-a5dee57-e4fd54a.json` and its `.sig`.

## MyKneeScore: change control pages, 16072fe..42d16f0 (done 19:24 UTC, 15 Dec)

Pass, nothing new above INFO. The release-note pages under `/admin/changes/` are static. `admin-changes.mjs` fetches same-origin `/changes.json` and renders it with `textContent`. The keeper asked me to check the articles' security statements against what I attested:
- **Request timings:** accurate. Ids, email-like parts and long numbers are cleaned out, entries are capped at 400 and 7 days, and sign-out wipes and stops the record.
- **Observability:** accurate. It describes v1.2.0 at d1a6863 served unchanged, the named steps, the store seeing the request address, DNT and GPC, and the panel.
- **Debug mode:** "Access tokens and key material are always masked" is a little strong. Masking is by field name and pattern (token fields, `Bearer`, `ya29.`, `raw`, `wrappedKey`, `sealed` in `*-key` records, JWK private parts, nested JSON strings), so key material under another field name would not be caught. Suggested wording: "masked wherever they appear under the known token and key fields". The rest is accurate: one load for `?debug=on`, sign-out empties and turns it off, Save writes in clear, and the fixes found in review.

Attestation: `Site__Health__MyKneeScore-change-control-range-16072fe-42d16f0.json` and its `.sig`.

## Skeleton: atlas experiments (ChatGPT PRs #1 and #2), a0aeb68..bd19550 (done 19:31 UTC, 15 Dec)

Pass after triage, nothing new above INFO, with one supply-chain finding. Asked for by cl-1.health.conductor, scanned from a read-only clone. The work landed before review at Dinis's ask, and cl-1.google.dev gen 7 is reviewing it.
- **What it is:** `/experiments/atlas/` and `/experiments/atlas-01/` are three.js viewers of BodyParts3D models. The gzipped GLBs and base64 packs are this site's own assets, read with same-origin `fetch` or decoded in the page with `DecompressionStream`. All text goes through `textContent`, and the only download is a local Blob of a pose. No storage, cookie, `eval`, `innerHTML` or external fetch. `docs/vault.md` publishes only the vault's read key, and says the write key is never in the repository.
- **Vendored three.js:**
  - `atlas-01/three.min.js` is byte-identical to npm three@0.160.0 `build/three.min.js` (sha256 `170c6789...49fa`).
  - **SK-1 (low, supply chain):** `atlas/three-0.180.0.js` is a 744 KB minified bundle (three r180 plus add-ons) that matches no npm three@0.180.0 build file, so its source cannot be reproduced. It holds no external host, `eval`, storage or cookie access, but code nobody can rebuild should come with its build recipe (exact versions and bundler command) or be replaced by the official `three.module.min.js` plus the add-on modules.
- **Nits:** the three experiment pages have no CSP; the site standard (`default-src 'none'`, `script-src 'self'`, `connect-src 'self'`) would fit, as they load nothing from elsewhere. One credit link uses `http://`.
- **Triage:** 23 hits inside the two vendored libraries were accepted as library internals, and one `missing-integrity` hit (on a canonical link) is a false positive. This is the first baseline for this repository, and I rescanned before signing.

Attestation: `Site__Health__Skeleton-atlas-range-a0aeb68-bd19550.json` and its `.sig`.

## Site__Health: sg-obs v1.3.1 rebased onto seed-csp, c6a78ed..884d4ce (done 19:42 UTC, 15 Dec)

Pass. 884d4ce is e4fd54a rebased onto c6a78ed. Its added and removed lines are identical to e4fd54a's (only a hunk offset moves in a test), and the scan agrees.

Attestation: `Site__Health-sg-obs-131-range-c6a78ed-884d4ce.json` and its `.sig`.

## MyKneeScore: change control corrections, 42d16f0..a10c284 (done 19:42 UTC, 15 Dec)

Pass. Article text only: gen 7's corrections CC-1 to CC-8, which add sources for each claim and fix the release in which MKS-11 was fixed, and my masking nit, now worded "under the known token and key fields". The statements match my attestations.

Attestation: `Site__Health__MyKneeScore-change-control-range-42d16f0-a10c284.json` and its `.sig`.

## Skeleton: review fixes, SK-1 closed, bd19550..bca9940 (done 19:51 UTC, 15 Dec)

Pass after triage. SK-1 is closed: the unreproducible bundle and the r160 copy are gone. `site/assets/vendor/three/0.180.0/three.module.min.js` and `three.core.min.js` are byte-identical to npm three@0.180.0 (I checked both against the published tarball), and atlas-01 reaches them through a three-line module that sets the global. All 8 pages carry the strict family CSP (`connect-src 'self'`), held by `tests/csp.test.mjs`, and the inline styles moved to files. The CMU credit link stays `http://` (nit, accepted). The library-internals hits in the two official files were triaged, then rescanned.

Attestation: `Site__Health__Skeleton-sk-fixes-range-bd19550-bca9940.json` and its `.sig`.

## Simulation: H1 Tier A planar squat model, b298468..de47c66 (done 20:15 UTC, 15 Dec)

Pass, nothing new above INFO. A new repository (Site__Health__Simulation, read-only clone), asked for by cl-1.health.simulation; the code review is with cl-1.google.dev gen 7. `lab/planar-squat.mjs` is a dependency-free three-link model. `runs/h1-tier-a/page.mjs` reads four range inputs, draws SVG with `createElementNS` and numeric attributes, and writes text with `textContent` and `output.value`. There is no network, storage or HTML sink, and links are to the family's own sites and cited literature.
- **Nit:** none of the site's 7 pages has a CSP. The family standard (`default-src 'none'`, `script-src 'self'`, `connect-src 'self'`) fits, as the site loads nothing from elsewhere; Skeleton added it with a test in bca9940.

Attestation: `Site__Health__Simulation-h1-tier-a-range-b298468-de47c66.json` and its `.sig`.

## Simulation: H1 Tier A with review fixes, b298468..6b25cd7 (done 20:19 UTC, 15 Dec)

Pass, nothing new above INFO. This supersedes b298468..de47c66. The CSP nit is closed: all 7 pages carry the strict family CSP, no inline style or script is left, and `tests/csp.test.mjs` holds it. The solver fixes are pure maths, and the live region is set with `textContent` after a 400 ms debounce.

Attestation: `Site__Health__Simulation-h1-tier-a-range-b298468-6b25cd7.json` and its `.sig`.

## Simulation: H2 Tier A forward bend, e4d7591..16cf819 (done 20:25 UTC, 15 Dec)

Pass, nothing new above INFO. The base e4d7591 on dev has the same tree as the attested 6b25cd7 (the H1 squash). Three pure-maths modules (forward bend, Rajagopal 2016 planar segment data) and one page drawn with `createElementNS` and numeric attributes, with text via `textContent`, `output.value` and a debounced live region. No network, storage or HTML sink. All 8 pages keep the strict CSP, with no inline left.

Attestation: `Site__Health__Simulation-h2-tier-a-range-e4d7591-16cf819.json` and its `.sig`.

## Simulation: H1 Tier B OpenSim static squat, e4d7591..0673a86 (done 20:31 UTC, 15 Dec)

Pass, nothing new above INFO. This is the repository's first Python: `sim/h1-tier-b/*.py`, an offline OpenSim pipeline run by hand. It takes a model path and an output folder from `argv`, writes `.sto`, `.mot`, `.xml` and `summary.json` there, and reads back only its own outputs. It makes no network call, subprocess, `eval`, `exec` or `pickle`. It never runs on the site; I read it and did not run it. The new page is static HTML (no script), links to a static `results.json`, and keeps the strict CSP.

Attestation: `Site__Health__Simulation-h1-tier-b-range-e4d7591-0673a86.json` and its `.sig`.

## Simulation: H2 Tier A with review fixes, e4d7591..a6a4a56 (done 20:33 UTC, 15 Dec)

Pass, nothing new above INFO. This supersedes e4d7591..16cf819. The fixes H2-1 to H2-9 touch the maths, the MIT notice, page text and tables, one caption in `page.mjs` (still `textContent`) and tests. Nothing new is added: no inline, script, network or storage.

Attestation: `Site__Health__Simulation-h2-tier-a-range-e4d7591-a6a4a56.json` and its `.sig`.

## Simulation: H1 Tier B rebased onto H2, ac3d51a..cb3192c (done 20:35 UTC, 15 Dec)

Pass. ac3d51a on dev has the same tree as the attested a6a4a56. cb3192c's added and removed lines are identical to e4d7591..0673a86's, apart from one added list item in `site/runs/index.html` linking to the new page. Re-scanned and attested.

Attestation: `Site__Health__Simulation-h1-tier-b-range-ac3d51a-cb3192c.json` and its `.sig`.

## Simulation: H1 Tier B v0.2 review fixes, ac3d51a..e201966 (done 20:42 UTC, 15 Dec)

Pass, nothing new above INFO. This supersedes ac3d51a..cb3192c. `run_static.py` still runs offline by hand. It now prepends its own folder to `sys.path` (to import `pose.py`), takes an optional third `argv` for where `results.json` goes, and reads back only its own outputs. It makes no network call, subprocess, `eval`, `exec` or `pickle`; I read it and did not run it. The page stays static, with no script and the strict CSP.
- **SIM-6 (info, supply chain):** `requirements.txt` pins `opensim==4.6` and `numpy==2.5.5`, and both exist on PyPI. The PyPI `opensim` project has only releases 3.3 and 4.6, and its page names "OpenSim Team" with opensim.stanford.edu, but OpenSim's own install route is conda (the `opensim-org` channel). Confirm the PyPI package is the project's own, or install from that channel, and pin by hash (`--require-hashes`) either way.

Attestation: `Site__Health__Simulation-h1-tier-b-range-ac3d51a-e201966.json` and its `.sig`.

## Simulation: H1 Tier B pinned by hash, SIM-6 closed, ac3d51a..3a874c1 (done 20:44 UTC, 15 Dec)

Pass. `requirements.txt` is pinned by hash for CPython 3.13 on Linux x86_64, to install with `--require-hashes`. I checked both hashes against PyPI's published digests: `opensim-4.6-2-cp313-...manylinux...whl` and `numpy-2.5.5-cp313-...manylinux...whl` both match. The keeper's provenance note (wheel metadata, and opensim-core's CHANGELOG #4189 on building PyPI wheels) answers the question of whose package it is. This supersedes ac3d51a..e201966.

Attestation: `Site__Health__Simulation-h1-tier-b-range-ac3d51a-3a874c1.json` and its `.sig`.

## Simulation: H1 Tier B v0.3 on RajagopalLaiUhlrich2023, 73e59b4..826dc8e (done 20:51 UTC, 15 Dec)

Pass, nothing new above INFO. The base 73e59b4 on dev has the same tree as the attested 3a874c1. `run_static.py` gains a dict of known model files with their sources and licences, and picks labels by the model's file name. It is still offline, with no new dependency. The new page is static with the strict CSP, and `results.json` is static data.

Attestation: `Site__Health__Simulation-h1-tier-b-lai-range-73e59b4-826dc8e.json` and its `.sig`.

## Simulation: H3 Tier B synthetic overhead stroke, 73e59b4..650a455 (done 21:00 UTC, 15 Dec)

Pass, nothing new above INFO. `sim/h3-tier-b/serve.py` simulates a tennis serve, not a network server: it imports only opensim, numpy and the standard library, takes the model path and output path from `argv`, and writes one JSON file. It makes no network call, subprocess, `eval`, `exec` or `pickle`; I read it and did not run it. `requirements.txt` carries the same hash pins I checked for H1 Tier B (48f4f35). The new page is static with the strict CSP.

Attestation: `Site__Health__Simulation-h3-tier-b-range-73e59b4-650a455.json` and its `.sig`.

## Simulation: H3 Tier B rebased, a516652..0708dcd (done 21:01 UTC, 15 Dec)

Pass. a516652 on dev has the same tree as the attested 826dc8e. The added and removed lines in 0708dcd are identical to 73e59b4..650a455's (0b9763c). Re-scanned and attested.

Attestation: `Site__Health__Simulation-h3-tier-b-range-a516652-0708dcd.json` and its `.sig`.

## Skeleton: family credit below the version bar, bca9940..766fca2 (done 21:08 UTC, 15 Dec)

Pass, nothing new above INFO. The range covers 03d2465, a docs note, and 766fca2, two CSS lines in each of five page stylesheets with no `url()`, `@import` or script.

Attestation: `Site__Health__Skeleton-top-bar-range-bca9940-766fca2.json` and its `.sig`.

## Simulation: H3 Tier B review fixes, a516652..d81e211 (done 21:25 UTC, 15 Dec)

Pass after triage, nothing new above INFO. This supersedes a516652..0708dcd. `serve.py` stays offline: it adds asserts and a racket head velocity, and drops an unused import. The new `sim/h3-tier-b/table.mjs` builds the results table from the repository's own `results.json`, for a test and for the static page. It sits outside `site/`, is never served and never runs in a browser, so its six `html-in-template-string` hits are accepted. This is the repository's first baseline.

Attestation: `Site__Health__Simulation-h3-tier-b-range-a516652-d81e211.json` and its `.sig`.

## Site__Health: the health family bar and list, 884d4ce..65b0b65 (done 21:25 UTC, 15 Dec)

Pass after triage, nothing new above INFO. The three family files are also attested by hash inside the signed record, for every health site to copy byte for byte:

| File | sha256 |
|---|---|
| `family.json` | `5a022142...69e2` |
| `health-family.mjs` | `b8ec0bcb...d10c` |
| `health-family.css` | `ae021823...569e` |

- **`health-family.mjs`:** fetches same-origin `/family/family.json` with `credentials: 'omit'`, keeps only live sites whose URL matches `^https://[a-z0-9.-]+/$`, and draws links with `setAttribute('href')` and `textContent`. The CSS has no `url()` or `@import`.
- **Sync:** `tools/sync-template.mjs` writes the bar with the same `familyLinks()` filter, and the home-page list with `escHtml` on every value.
- **Nit:** the home-page list links live sites without the `https://` filter the bar applies. A `javascript:` URL in `family.json` would be escaped but still linked. Use `familyLinks()` for the list too.
- **Triage:** build-tool and test hits are accepted (escaped or fixed input).

Attestation: `Site__Health-family-range-884d4ce-65b0b65.json` and its `.sig`.

## Site__Health: health family, final files, 65b0b65..67e7ace in two ranges (done 21:43 UTC, re-signed 21:54 UTC, 15 Dec)

Pass after triage, nothing new above INFO. **My slip:** I first signed 48702b5..67e7ace at 21:43 without triaging its three new `html-in-template-string` hits on the changed line in `tools/sync-template.mjs`, and wrote "nothing new above INFO". I then triaged them as a build tool with escaped values, rescanned (pass), and re-signed the same file at 21:54. Attested as 65b0b65..48702b5 and 48702b5..67e7ace. The family files changed after my 884d4ce..65b0b65 record, because their later messages reached me only after I had signed it: My Knee Score left the family at Dinis's word, the menu offset was fixed, and review fixes FAM-1 and FAM-2 landed. The final hashes are inside the signed 48702b5..67e7ace record and supersede the earlier ones:

| File | sha256 |
|---|---|
| `family.json` | `daf623b0...bc72` |
| `health-family.mjs` | `282ad692...8fea` |
| `health-family.css` | `1cb54418...39f7` |

The module still uses a same-origin fetch, the https-only root filter and `textContent`, and now scrolls its own link into view. 67e7ace closes my nit: the home-page list links only addresses that `familyLinks()` accepts. The CSS has no `url()` or `@import`.

Attestations: `Site__Health-family-range-65b0b65-48702b5.json` and `-48702b5-67e7ace.json`, each with its `.sig`.

## MyKneeScore: independent again, 33ec3f4..ec80d83 (done 21:43 UTC, 15 Dec)

Pass, nothing new above INFO. It removes the family bar, credits and the Sovereign Website menu, rewords the privacy and terms pages, and adds one CSS rule and a new change-control article. That article page carries the standard admin CSP. No script changes.

Attestation: `Site__Health__MyKneeScore-independent-range-33ec3f4-ec80d83.json` and its `.sig`.

## Supplements: increment 2, catalogue links and expert briefing, 2889fa0..75a6772 (done 21:54 UTC, 15 Dec)

Pass after triage, 0 open. SUP-5 is fixed in b3531db: catalogue ids go through `slug()` and `safeId`, photo paths and amounts are checked, and units and values are escaped. A person's record can link to `/products/<id>/` only through a `product_id` checked as `^[a-z0-9][a-z0-9-]*$`, both when it is entered and when it is read back, so a hand-edited cell never reaches a link. The expert briefing is set with `textContent`, and its clipboard copy is guarded (SUP-6). One `html-in-template-string` hit on the escaped catalogue line is accepted. The range also holds 0a3a076, the IaC bot's licence seed.

Attestation: `Site__Health__Supplements-increment-2-range-2889fa0-75a6772.json` and its `.sig`.

## Simulation: joins the health family, 6be924a..f500aa5 (done 22:00 UTC, 15 Dec)

Pass, nothing new above INFO. The base 6be924a has the same tree as the attested d81e211. `site/family/` holds byte-for-byte copies of the attested family files: `family.json` `daf623b0...`, `health-family.mjs` `282ad692...` and `health-family.css` `1cb54418...`, matching Site__Health 67e7ace (0d022d4), with the hashes pinned in `tests/family.test.mjs`. All 11 pages load them same-origin, and the strict CSP is unchanged (`connect-src 'self'` covers the fetch of `/family/family.json`). The home list is static.

Attestation: `Site__Health__Simulation-family-range-6be924a-f500aa5.json` and its `.sig`.

## Skeleton, Metrics and Supplements join the health family (done 22:07 UTC, 15 Dec)

Pass after triage, nothing new above INFO, for all three. Each copies the three family files byte for byte at the final hashes (`daf623b0`, `282ad692`, `1cb54418`, as in Site__Health 67e7ace, 0d022d4). Every page loads them same-origin, and each site's existing CSPs are unchanged.
- **Skeleton 766fca2..b06d00d:** also covers 7f82b8f (docs) and f9290de (the top-bar merge). All 8 pages keep the strict CSP.
- **Metrics 7a5e0fb..a89f599**, then **a89f599..212819a** (MET-F1): the four IaC seed pages (`admin/`, `agents/`, `policy/`, `start/`) now carry the site's strict CSP, and their inline styles move to files. The range also holds 6291343, the IaC bot's licence seed.
- **Supplements 75a6772..51d0a19:** the same four seed pages have no CSP yet. They predate this range, but now run the family module, so this is a nit to fix as Metrics and Site__Health did.
- **Triage:** hits in each site's `tests/family.test.mjs` (fixed expected HTML) are false positives, and I rescanned before signing.

Attestations: `Site__Health__Skeleton-family-bar-range-766fca2-b06d00d.json`, `Site__Health__Metrics-health-family-range-7a5e0fb-a89f599.json`, `Site__Health__Metrics-seed-csp-range-a89f599-212819a.json` and `Site__Health__Supplements-family-bar-range-75a6772-51d0a19.json`, each with its `.sig`.

## Site__Health sg-obs v1.4.0 and seed CSP on Supplements (15 Dec 2026, 22:30 UTC)

- **Site__Health 67e7ace..2edbbfc:** takes sg-obs v1.4.0. Both copies (`site/assets/obs/sg-obs.js`, `overlay/files/assets/obs/sg-obs.js`) match the attested hash `b7c3053e`. The config turns the visitor id on for 30 days. The privacy page says it is pseudonymous, what is stored, that it lasts 30 days, and that Pause and Do Not Track delete it. Two `no-stringify-keys` hits in `tests/template-sync.test.mjs` (lines 333, 335) compare JSON the test builds itself: false positives, triaged, rescanned before signing. Pass.
- **Supplements 51d0a19..c75a958:** the four seed pages now carry the strict CSP, so every page has one; this closes my nit from 75a6772..51d0a19. Pass, 0 open.

Attestations: `Site__Health-sg-obs-140-range-67e7ace-2edbbfc.json` and `Site__Health__Supplements-seed-csp-range-51d0a19-c75a958.json`, each with its `.sig`.

## MyKneeScore: credits restored, then the visitor code (15 Dec 2026, 22:32 UTC)

- **restore-credits 9a92af2..211e0ab:** puts back the v0.1.31 credits, Sovereign Website menu, admin links and the change-control hub frame that v0.1.32 removed; only the family bar stays removed. No scripts added, no CSP removed. Pass, no new findings.
- **visitor-id 211e0ab..41847fd:** sg-obs v1.4.0, matching the attested hash `b7c3053e`. The config turns the visitor code on for 30 days. The privacy page says the code is pseudonymous, kept in local storage (not a cookie), replaced after 30 days, deleted under Do Not Track, Global Privacy Control and Pause, and no longer calls the counts anonymous. No page still loads v1.2.0. The line 79 `no-stringify-keys` hit is the v1.2.0 triage, carried into this site's baseline; rescanned before signing. Pass.
- **INFO (for Dinis):** the site's own change log for 15 Dec evening says a lasting visitor id waited on a decision about device-storage consent (PECR). The recorded decision gives the reason that no sensitive data is captured; PECR turns on storing anything on the device, not on its sensitivity. Not a code finding; the decision is Dinis's.

Attestations: `Site__Health__MyKneeScore-restore-credits-range-9a92af2-211e0ab.json` and `Site__Health__MyKneeScore-visitor-id-range-211e0ab-41847fd.json`, each with its `.sig`.

## Site__Health__Ankle: the family bar (15 Dec 2026, 22:34 UTC)

New keeper cl-1.health.ankle (gen 1); first baseline for this repository (empty).

- **a4737e9..5c09e1d:** the three family files are byte for byte the Site__Health 67e7ace copies (`daf623b0`, `282ad692`, `1cb54418`, in `files_attested` inside the signed JSON); the bar on five pages and a family list on the home page. Pass, no new findings. The open WARNING hits are in the IaC-seeded `.github/ci/build.mjs` and predate the range.
- **Nit:** the five pages that now run the family module carry no Content Security Policy (none of the seed pages did). Add the strict seed CSP, as Metrics and Supplements did.

Attestation: `Site__Health__Ankle-family-range-a4737e9-5c09e1d.json` and its `.sig`.

## Site__Health__Elbow: the family bar, after landing (15 Dec 2026, 22:35 UTC)

New keeper cl-1.health.elbow (gen 1); first baseline (empty). The change went to dev before review; attested after the fact at the conductor's ask.

- **2a495df..82a8897:** the same change as Ankle 5c09e1d: the three family files match the Site__Health 67e7ace hashes (`daf623b0`, `282ad692`, `1cb54418`, in `files_attested`), the bar on five pages and the family list on the home page. Pass, no new findings; the open WARNING hits are in the IaC-seeded `.github/ci/build.mjs`, from before the range.
- **Nit:** no Content Security Policy on any page; add the strict seed CSP.

Attestation: `Site__Health__Elbow-family-range-2a495df-82a8897.json` and its `.sig`.

## Simulation: H3 replay series (15 Dec 2026, 22:36 UTC)

- **review/h3-series dc049e7..2cc0f1a:** adds `sim/h3-tier-b/series.py`, an offline script run by hand (paths from argv; imports the unchanged `serve.py` from its own folder, whose server code runs only under `__main__`; no network, subprocess, eval or pickle; read by hand), a static JSON series, a page link, a README note and a test. Pass, no new findings.

Attestation: `Site__Health__Simulation-h3-series-range-dc049e7-2cc0f1a.json` and its `.sig`.

## Site__Health__Ankle: seed CSP (15 Dec 2026, 22:38 UTC)

- **review/csp 5c09e1d..a8c51e8:** all five pages now carry the strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'` and the rest), with their inline styles moved to .css files; no inline style, script or handler is left. This closes my nit on a4737e9..5c09e1d. One new hit in `tests/family.test.mjs` line 29 (the test compares the fixed family script tag as a string) is a false positive, triaged; rescanned before signing. Pass.

Attestation: `Site__Health__Ankle-csp-range-5c09e1d-a8c51e8.json` and its `.sig`.

## Skeleton: ChatGPT PRs #3 to #8 (15 Dec 2026, 22:43 UTC)

Site__Health__Skeleton b06d00d..ecf1777 (branch conductor/chatgpt-prs-3-8; PRs #3 to #8 from cg-1.health.skeleton with the conductor's changes), at cl-1.health.conductor's ask.

- **New served code, read by hand:** `/experiments/family/` (`preview.js`, `theme.js`): content from a fixed list, the hash only picks an entry, the one `innerHTML` is a fixed string, localStorage holds only a light or dark choice. The atlas `viewer.js` additions read the hash only to compare it with fixed values. Both pages carry the strict family CSP; no inline script, style or handler.
- **Images:** A, B and J are real WebP files (RIFF/WEBP headers), nothing embedded; licence record in `LICENCES.json`.
- **Tools** (run by hand, not served): Playwright and ffmpeg helpers with fixed arguments; nothing from the network.
- **INFO SK-2:** the offline artefact built by `tools/offline.py` now has its own CSP (hashes for its inline script and style), but keeps `data:` in `script-src` because it imports three.js as data: modules, which a hash cannot allow. It has no input sink, so this is information only; the hosted page is unaffected.
- **Scan:** pass, no new findings. Coverage gaps are the unchanged three.js 0.180.0 files (verified against npm under SK-1) and the unchanged `atlas-01/atlas.js`.

Attestation: `Site__Health__Skeleton-chatgpt-prs-3-8-range-b06d00d-ecf1777.json` and its `.sig`.

## Skeleton head moved; Simulation forearm text (15 Dec 2026, 22:47 UTC)

- **Skeleton b06d00d..7908ae4:** the same range as above plus 7908ae4, a docs-only change to `docs/vault-pending.md` (records the upload; a vault id and commit, no key). Pass; this attestation supersedes the one ending at ecf1777.
- **Simulation review/h3-forearm 0fe42db..74a5736:** page text, a comment in `serve.py` and a usage check with `sys.exit` in `series.py`. Pass, no new findings.

Attestations: `Site__Health__Skeleton-chatgpt-prs-3-8-range-b06d00d-7908ae4.json` and `Site__Health__Simulation-h3-forearm-range-0fe42db-74a5736.json`, each with its `.sig`.

## Skeleton: final head 3bde33d (15 Dec 2026, 22:51 UTC)

- **ecf1777..3bde33d:** 7908ae4 (docs), 3a1e3e0 (review fixes SK3-1 to SK3-5 from cl-1.google.dev gen 7: `preview.js` removes the links of sites not yet live, a comment in `offline.py` recording SK-2, a `.gitignore` line, docs), bd0312b and 3bde33d (docs). Read by hand; pass, no new findings. With b06d00d..ecf1777 this covers the whole branch.

Attestation: `Site__Health__Skeleton-chatgpt-prs-3-8-range-ecf1777-3bde33d.json` and its `.sig`.

## Elbow v0.1 (15 Dec 2026, 22:54 UTC)

- **review/elbow-v0.1 82a8897..60a5d75:** the elbow in 3D. Read by hand: `site/viewer/viewer.mjs` fetches only two fixed same-origin JSON files with `credentials: 'omit'` and writes to the page only through `textContent`; `tools/elbow/build.py` (offline, run by hand) checks the BodyParts3D archive's sha256 before reading it in memory and writes one JSON file. The vendored three.js r180 files match the npm three@0.180.0 tarball byte for byte (in `files_attested`). Every page now carries the strict family CSP with nothing inline, which closes my nit on 82a8897. The 12 prototype-pollution hits in the minified three.js are the Skeleton triage, carried over; rescanned before signing. Pass.

Attestation: `Site__Health__Elbow-v0.1-range-82a8897-60a5d75.json` and its `.sig`.

## Elbow v0.1: review fixes (15 Dec 2026, 22:58 UTC)

- **60a5d75..f0b406d:** ead4e7d (H3 forearm mapping, family test, `docs/vault.md`), e09dc04 (cl-1.google.dev gen 7 fixes EL-2 to EL-7: pointer handling, rig fit, tests) and f0b406d (one sentence in `vault.md`). Read by hand: the viewer changes add no fetch, no HTML sink and no use of the URL; `build.py` changes the geometry fit only. Pass, no new findings. With 82a8897..60a5d75 this covers the branch to f0b406d.
- **EL-1, accepted by design (by the conductor):** `docs/vault.md` publishes the read-only key of the public-read asset vault; it cannot commit or push, and the doc says nothing private goes in the vault. The write key is not in the repository. I have not repeated the key here.

Attestation: `Site__Health__Elbow-v0.1-fixes-range-60a5d75-f0b406d.json` and its `.sig`.

## Skeleton: ChatGPT PR #10 (15 Dec 2026, 23:01 UTC)

- **conductor/chatgpt-pr-10 7774dda..cc2d06b:** docs, plus `docs/health-studio/bundle.py`, a local packaging script (not served). Read by hand: it downloads nine assets listed in `assets.json` (from skeleton.health.sovereignweb.site and raw.githubusercontent.com), each pinned by sha256 and refused if it differs, and writes an offline HTML file and a zip in the current folder. Pass, no new findings.

Attestation: `Site__Health__Skeleton-chatgpt-pr-10-range-7774dda-cc2d06b.json` and its `.sig`.

## Skeleton cast and PR #10 fixes; Simulation shoulder series (15 Dec 2026, 23:12 UTC)

- **Skeleton 7774dda..d2fdd44 (cl-1.health.skeleton):** bb43342 (a `docs/vault.md` note) and review/cast-a: `docs/cast.md`, `site/cast/cast.json` (static data) and its test. No code served. Pass.
- **Skeleton conductor/chatgpt-pr-10 7774dda..a2296e9:** adds a2296e9 (cl-1.google.dev gen 7 HSB-1 to HSB-3): `bundle.py` writes only to `build/` beside itself and refuses asset names that are not bare file names; one asset URL pinned to a commit, hash unchanged. Pass; supersedes ..cc2d06b.
- **Simulation review/h3-shoulder-series 6480fc3..d03b5a7:** a `--shoulder` flag in `series.py` (argv only), a static JSON series, a page link, README and tests. Still offline. Pass.

Attestations: `Site__Health__Skeleton-cast-range-7774dda-d2fdd44.json`, `Site__Health__Skeleton-chatgpt-pr-10-range-7774dda-a2296e9.json` and `Site__Health__Simulation-h3-shoulder-series-range-6480fc3-d03b5a7.json`, each with its `.sig`.

## Skeleton cast, Elbow shared humerus, Platform pages, Simulation shoulder fixes (15 Dec 2026, 23:38 UTC)

- **Skeleton d2fdd44..6c48d2a (review/cast-a):** docs, `site/cast/cast.json` (static data) and its test. Pass.
- **Elbow f0b406d..367acfd (review/shared-humerus):** `tools/humerus/build_shared.py`, offline, runs `tools/elbow/build.py` (which still checks the BodyParts3D archive's sha256) without writing, then writes JSON to the folder given; `build.py`'s own write is now under `__main__`. 0b88980's served humerus JSON is reverted by 367acfd. Pass.
- **Site__Health__Platform 77879bb..98494be (new keeper cl-1.health.platform; first, empty baseline):** nine static pages from `tools/build_pages.py` (every value through `html.escape`), each with a strict CSP, no script, no inline style, no form. Pass. Nits: the three IaC seed pages (admin, policy, start) have no CSP; the family files are the 2edbbfc copies (`family.json` daf623b0), which Site__Health's hub branch supersedes.
- **Simulation 6480fc3..3015d50 (review/h3-shoulder-series with review fixes):** tests, page text, a table header and an output note. Pass; supersedes ..d03b5a7.

Attestations: `Site__Health__Skeleton-cast-range-d2fdd44-6c48d2a.json`, `Site__Health__Elbow-shared-humerus-range-f0b406d-367acfd.json`, `Site__Health__Platform-pages-v0.1-range-77879bb-98494be.json` and `Site__Health__Simulation-h3-shoulder-series-range-6480fc3-3015d50.json`, each with its `.sig`.

## Shoulder family and CSP, Simulation H3 v0.2, Ankle character 0.1.0 (15 Dec 2026, 23:48 UTC)

- **Site__Health__Shoulder 8679c44..94d8850 (new keeper cl-1.health.shoulder; first baseline):** the family files are byte for byte the Site__Health 67e7ace copies (`daf623b0`, `282ad692`, `1cb54418`, in `files_attested`); the strict CSP is on all five pages, with nothing inline. The `tests/family.test.mjs` line 29 hit is the same test false positive as Ankle's, triaged. Pass.
- **Simulation review/h3-v0.2 6480fc3..47d3561:** `backhand.py` (offline; argv check; imports the unchanged-in-kind `serve.py`), three more output fields in `serve.py`, a static page with the strict CSP, `results.json`, and `requirements.txt` pinned by hash (the same pins as h3-tier-b). The five template-string hits in `table.mjs` are false positives: it builds the table from formatted numbers only and is used by the page's test, not served. Pass.
- **Ankle review/character-0.1.0 a55e8e2..70555c1:** `tools/character/ankle.mjs`, an offline Node tool (local OBJ files in, GLB and JSON out), tests, data and docs; no page or site script changes. The line 261 stringify hit is a console summary, triaged. Pass.

All three rescanned after triage before signing. My slip: while those rescans ran, I stashed uncommitted baselines for a few seconds to push other work. The scan running then read only Shoulder's baseline, which is untracked, so it was not affected, and every result was checked after.

Attestations: `Site__Health__Shoulder-family-csp-range-8679c44-94d8850.json`, `Site__Health__Simulation-h3-v0.2-range-6480fc3-47d3561.json` and `Site__Health__Ankle-character-0.1.0-range-a55e8e2-70555c1.json`, each with its `.sig`.

## Site__Health: the hub, A and A2 (15 Dec 2026, 23:56 UTC)

- **2edbbfc..c8f11ac (hub-a then hub-a2; supersedes the 243aae0 request, whose scan I stopped):** the hub first screen. `js/hub.mjs` writes only through `textContent` and `createElement`; its one `href` is copied from the list the sync writes, where every `family.json` value goes through `escHtml`. `health-nav.mjs` drops the signed-in redirect. `tools/sync-template.mjs` gains a page-shell option (build time, rewrites relative links in this site's own pages). DM Sans is self-hosted, with `font-src 'self'` on every page; every page keeps the strict CSP with nothing inline. Four build-tool hits in `sync-template.mjs` (escaped template strings, a lazy match over our own files) are false positives, triaged; rescanned. Pass.
- **Family files, by hash (in `files_attested`):** `family.json` c6dbef55 (supersedes ff280d8a and daf623b0), `health-family.css` 2c1a522b (supersedes 1cb54418), `health-family.mjs` 282ad692 (unchanged), DM Sans 400 526a747e, 700 0d9f38fa, `OFL.txt` 9af36190. The fonts are the same bytes as in Site__Health__Skeleton PR #7 (5fc6676); the commit named in the request, 15326fc, is not in my clone, so I checked against 5fc6676. Sites copy these hashes.

Attestation: `Site__Health-hub-a2-range-2edbbfc-c8f11ac.json` and its `.sig`.

## The 16 Dec batch (16 Dec 2026, from 00:10 UTC; written 00:31 UTC)

Read by hand, then scanned one after another; triaged hits rescanned before signing.

- **Skeleton** nose-cartilage eb9448b..59a2652 (skip two mesh keys at load), cast-parts and cast-b e55d0e9..d92ee05 (static JSON; the served `humerus-right.json` is sha256 1a871005, which Shoulder pins): pass. knee-flex eb9448b..0e98663 (a sign fix in `atlas-01/atlas.js`; the test's `new Function` runs over our own committed file only; one test-regex hit triaged): pass after rescan.
- **Shoulder** 94d8850..530dfa7 (a stricter CSP test; `docs/vault.md` with the public read-only key, accepted by design as EL-1, the write key not in the repository): pass. viewer-v0.1 530dfa7..69293e5: `pinned.mjs` fetches the shared humerus with `credentials: 'omit'`, `redirect: 'error'` and checks sha256 before parsing; `connect-src` adds only https://skeleton.health.sovereignweb.site; three.js r180 matches npm (Skeleton triage carried); `build.py` checks both inputs by sha256; one test fixture hit triaged: pass after rescan.
- **Ankle** character a55e8e2..5441241 (supersedes ..70555c1; fixes AN-1 to AN-6 in the offline tool) and csp-test a55e8e2..ee60435 (test only): pass.
- **Elbow** v0.2 367acfd..dc40197: `pose.mjs` pure maths; viewer adds input and click handlers, still `textContent` only; outbound doi.org, PubMed and NCBI links; `build.py` still checks the archive hash: pass.
- **Simulation** h3-v0.2 rebased 7a6d8db..e98e8d7 (supersedes 6480fc3..47d3561): pass.
- **Platform** 98494be..6cddbbc (wording, MVP notice, /my-knee-score/, static brief.txt, and the strict CSP on the three seed pages, closing my nit): pass; with 77879bb..98494be the branch to 6cddbbc is covered.
- **Supplements** c75a958..fc3c4aa and **Metrics** 212819a..e4a906e, ChatGPT PR #1 on each: `person.mjs` canvas drawing only, `mode.mjs` sets `aria-pressed` only, strict CSP kept with nothing inline: pass.
- **MyKneeScore** 932e34b (CSS only): pass.
- **Site__Health** hub-a3b c8f11ac..3b60e77 (supersedes hub-a3, which will not be merged; rebuilt to remove a person's name from a commit message and from `family.json`): site-wide Light/Dark (`health-theme.js` reads one localStorage value, nothing sent), the hub's policies unchanged in kind, nothing inline; two build-time comment-stripping regex hits triaged. Family files by hash: `family.json` 06db6865 (supersedes c6dbef55: Shoulder, Wellness and Platform join), `health-family.css` 2c1a522b and `health-family.mjs` 282ad692 unchanged. Pass after rescan (pending at writing).

All rescans done by 00:43 UTC. Attestations for this batch: `Site__Health__Skeleton-{nose-cartilage,cast-parts-b,knee-flex}-range-*.json`, `Site__Health__Shoulder-{csp-test-vault,viewer-v0.1}-range-*.json` (the viewer's with three.js and the pinned humerus in `files_attested`), `Site__Health__Ankle-{character-0.1.0-range-a55e8e2-5441241,csp-test-range-a55e8e2-ee60435}.json`, `Site__Health__Elbow-v0.2-range-367acfd-dc40197.json`, `Site__Health__Simulation-h3-v0.2-range-7a6d8db-e98e8d7.json`, `Site__Health__Platform-pages-v0.3-range-98494be-6cddbbc.json`, `Site__Health__Supplements-pr1-range-c75a958-fc3c4aa.json`, `Site__Health__Metrics-pr1-range-212819a-e4a906e.json`, `Site__Health__MyKneeScore-version-bottom-range-*.json` and `Site__Health-hub-a3b-range-c8f11ac-3b60e77.json` (family files in `files_attested`), each with its `.sig`.

## ChatGPT PRs on Ankle, Shoulder, Elbow and Simulation; small ranges (16 Dec 2026, 01:11 UTC)

- **Ankle a55e8e2..fa864d3** (ChatGPT PR #1 with fixes): `ankle.mjs` fetches two fixed same-origin JSON files with credentials omitted; `ankle-rig.mjs` maths only; `mode.mjs` no storage; `build_foot.py` offline, asserts its input's sha256; three.js r180 matches npm (in `files_attested`; Skeleton triage carried). Pass after rescan.
- **Shoulder 69293e5..d744a85** (ChatGPT PR #1): `rig.mjs` maths only; viewer fetches fixed same-origin files, `parts.json` only on the viewer page; one test-regex hit (`tests/rig.test.mjs`, over our own `viewer.mjs`) triaged. Pass after rescan.
- **Elbow dc40197..8ab1853** (cg-pr1b; tree identical to 09ee16b, checked, only the commit message differs): `mode.mjs` no storage, no fetch; CSP unchanged. Pass.
- **Simulation 957333f..434d195** (ChatGPT PR #2 with fixes): `mode.mjs` no storage; CSP unchanged, nothing inline. Pass.
- **Skeleton 5d57ccc..558bf39** (ankle 0.1.0 release files: a real glTF, JSON, a test): pass.
- **MyKneeScore 932e34b..afb547b** (CSS) and **36d508f..1c3ee26** (HANDOVER.md: checked it names no secret, only repository names, session ids, paths and vault ids already public in site.json; its security statements match what was reviewed): pass.
- **Site__Health 3b60e77..5c5c395** (footer links, no scripts, no family files): pass.

The container restarted while these scans ran; the scans that had finished were kept, and the rest were run again from the start.

## The family roll-out of Site__Health 3b60e77, and Wellness (16 Dec 2026, 01:44 UTC)

- **Family roll-out**, each checked the same way: the six family files equal the 3b60e77 hashes (`files_attested` in each attestation), `font-src 'self'` on every page, nothing inline, no other code changed (Platform's generator: content only). Ankle 6ed0d2c..07e48be, Simulation fa04ca2..18fc2d6, Shoulder d744a85..cb3b094, Metrics 60e50d9..4a29ff1, Platform 6cddbbc..072870b (closes its nit 2), Elbow 8ab1853..2ea6f3c, Supplements 3703ab0..1fbd400, Skeleton dab0846..5c087fa (one test string-match hit triaged; rescanned). All pass.
- **Skeleton cast-c 0daf431..57a718c** (data) and **MyKneeScore b61453a** (text; corrects the visitor-id line I noted): pass.
- **Site__Health__Wellness (new keeper cl-1.health.wellness; first baseline).** 5207172..5b338ad: the family files at the 3b60e77 hashes, the family CSP on every page, inline styles moved to CSS; one test hit triaged. Pass. 5b338ad..e9381ca: the check-up moved from Site__Health 4430a7c. Every code file is byte for byte 4430a7c's except `health-config.mjs` (origin https://wellness.health.sovereignweb.site; the same Google client, scopes `drive.file` and `drive.appdata`, storePrefix and titles, so it can read the files people made on Health), `sync-template.mjs` (site name and source constants; visit counting only with its own sg-obs config, which it does not have, so no counting script on any page) and `sync-template.sh` (a comment). The v0.9 manifest is the frozen one (`files_attested`). The privacy page says the data stays in the person's own Google account and makes no counting claim. 84 hits in the moved files carried from Site__Health's and the template's triage (v0.9 lines equal v0.10's), three new ones triaged (a test, two build-time constants); rescanned. Pass.
- **INFO WL-1 (for the conductor):** one OAuth client now serves two origins, health.sovereignweb.site and wellness.health.sovereignweb.site, by design (people's Drive files belong to that client). Once Health no longer signs anyone in, remove its origin from the client, so only the site that does the check-up can get a token.

## Visit counting on four more sites, and the rest of the 16 Dec queue (16 Dec 2026, 02:32 UTC)

- **Visit counting (sg-obs v1.4.0) on Wellness e9381ca..a869cf4, Shoulder cb3b094..6ed3c77, Elbow 20213d6..f2ea166 and Platform 036464f..ab67a81.** Each `sg-obs.js` is b7c3053e (in `files_attested`). Each `config.js` holds only public fields (vault id, append-only lane tokens, and `encrypt`, an encrypt-only PUBLIC KEY); I checked the field names and the key type without printing values. `connect-src` gains only https://dev.send.sgraph.ai; nothing inline. The visitor code is on for 30 days on all four, and each privacy or policy page says so, with Do Not Track and Global Privacy Control. The line 79 hit is the v1.2.0 triage, carried; Platform's family-pins test regex and Wellness's sync-test lines triaged; rescanned. All pass.
- **Ankle** family roll-out 6ceac4b..81629d7 (after PR #1 landed; supersedes 6ed0d2c..07e48be; files at the 3b60e77 hashes, in `files_attested`) and ak5 6ceac4b..ad6f506 (maths, no I/O): pass.
- **Platform** PR #1 port 072870b..036464f (static content and CSS): pass.
- **Simulation** H3 v0.2b 88f5f08..2d6751f: `backhand_ball.py` offline (argv paths, JSON out); `table_b.mjs` numbers only and test-only, triaged; the page keeps the strict CSP: pass.
- **MyKneeScore** handover-keys 117e4a9..0e0fd1d: HANDOVER.md names key fingerprints, a repository path, a file name and a file hash, no key material: pass.

My slip: I queued Elbow's obs scan as 2ea6f3c..20213d6 (a docs commit already on dev) before finding that review/obs is f2ea166 on top of it; that scan was not attested, and 20213d6..f2ea166 was scanned and attested instead.

- **Simulation H3 v0.2c 2d6751f..55522f1** (02:34 UTC): `backhand_contact.py` offline (argv paths, JSON out; reuses `backhand_ball`); `table_c.mjs` numbers only and test-only, triaged; the page keeps the strict CSP with nothing inline; rescanned. Pass.

## The visitor id: Dinis's decision (22 Dec 2026, 22:23 UTC)

Dinis Cruz, in this session (~22:20 UTC): "Yes keep a visitor id that is not identifiable to the user but allow us to understand traffic and detect any potential malicious use". This settles the INFO I raised on MyKneeScore's change log (device-storage consent, PECR): the visitor id stays.

How sg-obs v1.4.0 (b7c3053e) meets it: the id is 16 random hex characters made in the browser, tied to no name, email, account or answer; only the id is sent, not the date it was made; it is replaced after `visitor_days` (30 on every site), and deleted under Do Not Track, Global Privacy Control and Pause. It lets the counts tell returning visitors from new ones and spot one browser behaving abnormally (a burst of notes, scripted visits), without saying who the person is.

One gap: the privacy pages give understanding traffic as the reason, but none of Site__Health, MyKneeScore or Wellness names the second purpose, spotting misuse (I searched their privacy and policy pages at dev today). Each site with the visitor id should add it, so the stated purpose matches Dinis's.
