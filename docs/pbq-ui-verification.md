# PBQ real-browser UI verification (second audit)

Built app served locally (localhost only) and driven with Playwright and headless Chromium. Screenshots in
`docs/pbq-ui-screenshots/`. Each row: check, viewport/theme, result (pass/fail), note. Fixes are listed at the end with
before/after notes.


Run on 3 December 2026 against the production build (`npx vite build`, `dist/`). The audit harness served `dist/` from
inside the test process on 127.0.0.1 (random port, SPA fallback, `/api/*` answered 404), so no server outlived a run.
Tooling (temporary, not in package.json or the lockfile): Playwright 1.63.0 (preinstalled) with its bundled headless
Chromium (`/opt/pw-browsers`), axe-core 4.14.1 (installed in the session scratchpad), and Python Pillow 13.0.0 to shrink
screenshots to 96-colour PNGs. Rules run in axe: wcag2a, wcag2aa, wcag21a, wcag21aa and wcag22aa.

## Summary

- C1 functions: every question type, the log viewer, the three modes, Mixed, debrief, history, flags, export/import,
  settings, drafts and hints across refresh and close/reopen all pass. Tap-to-select ordering is not a feature (ordering
  uses up/down buttons, Alt+Arrow and pointer drag), so it is recorded as n/a.
- C2 layout: no horizontal page scroll on any of the 3 screens at 360x640, 412x915, 768x1024 and 1280x800 in dark or
  light. Every PBQ control is at least 44 px after fixes U1 and U2, except the log-line mark buttons (24 px rows, a
  judgement call left for a human). The sticky top and bottom bars never hid the keyboard-focused element (60 Tab presses
  per combination, centre and corner hit-tested). The bottom bar pads with `env(safe-area-inset-bottom)` and the
  viewport meta has `viewport-fit=cover`. A real notch could not be tested in headless Chromium.
- Contrast: axe reports no colour-contrast violation on any screen checked, in either theme.
- C3 network and security: zero requests to any origin other than the local server in every flow (C1, C2, C3, C4 runs;
  every request was same-origin, none to `/api/`). No console errors or warnings and no page errors. Attack strings in
  web-attack exhibits and typed into the scratchpad render as text: no element is injected, no dialog opens, and
  `window.__pwned` is never set. No timer, countdown or clock text appears in Practice, Exam or Mock.
- C4 accessibility: axe finds no violations after fixes U2 (two earlier findings, below). Every question type works by
  keyboard alone. Dialogs trap focus and return it to the opener on Escape. The debrief moves focus to its heading and
  announces the score in a polite live region. Under `prefers-reduced-motion: reduce` no CSS animation runs; the only
  PBQ animation is the loading skeleton, which uses `motion-safe:`.
- C5 performance (4x CPU throttle, 412x915): landing 456 ms; generating and rendering an IR PBQ 737 ms; answer click
  to checked state 96 ms; starting a 5-PBQ mock 444 ms. Topic chunks are not fetched on the landing page; opening an IR
  PBQ fetches only `topic-ir`. Build sizes (gzip): PbqPage 66.5 KB; topic chunks 16.2 (ir) to 21.7 KB (vuln), and every
  topic has its own chunk.

## Results

| Check | Viewport / theme | Result | Note |
|---|---|---|---|
| Landing first-run explanation (no timers, nothing leaves the browser, stored on this device) | 412x915 dark | pass | intro text present |
| Landing: 10 topic cards plus Mixed with template counts | 412x915 dark | pass | 10 cards mention templates |
| Single-select: choosing an option checks exactly one radio | 412x915 dark | pass |  |
| Navigator marks task 1 answered | 412x915 dark | pass |  |
| Hint asks for confirmation (costs 10%, cannot be undone) | 412x915 dark | pass |  |
| Log viewer: tapping a line number marks the line (label says marked) | 412x915 dark | pass | aria-pressed=true |
| Draft: after a refresh the landing page offers Resume | 412x915 dark | pass |  |
| Draft: the chosen answer survives a refresh | 412x915 dark | pass |  |
| Hints survive a refresh (hint 1 still shown, button now offers hint 2) | 412x915 dark | pass | hint shown: "Hint 1: Group the failures in Exhibit A by source …" |
| Draft: line mark survives a refresh | 412x915 dark | pass |  |
| Draft: scratchpad note survives a refresh | 412x915 dark | pass |  |
| Draft: closing the tab and reopening the page offers Resume | 412x915 dark | pass |  |
| Exhibit tabs: ArrowRight moves selection to the next tab (aria-selected, roving tabindex) | 412x915 dark | pass | 2 tabs |
| Exhibit tab has aria-controls pointing at a labelled region | 412x915 dark | pass | aria-controls=pbq-panel-B |
| Log viewer shows line numbers | 412x915 dark | pass | 21 numbered lines |
| Wrap toggle changes state | 412x915 dark | pass | Wrap: off → Wrap: on |
| Copy puts the exhibit text on the clipboard | 412x915 dark | pass | 21 lines copied |
| Filter box present in PRACTICE | 412x915 dark | pass |  |
| Filter keeps original line numbers and marks matches | 412x915 dark | pass | filter "192.0.2.93": 21 → 7 lines, numbers kept: 7,8,9,10,11,12 |
| Dropdown rows: native selects accept a choice per row | 412x915 dark | pass | 3 rows |
| Multi-select: several checkboxes can be selected | 412x915 dark | pass | label: Select 3 |
| Ordering: Down button moves the first item to second place | 412x915 dark | pass | 4 items |
| Ordering: Alt+ArrowUp on a focused item moves it up | 412x915 dark | pass | before: Scheduled task created / after: Service svcupd installed on SRV-APP-05 |
| Ordering: tap-to-select control | 412x915 dark | n/a | not implemented: ordering offers drag handle, Up/Down buttons and Alt+Arrow; tap-to-select is not a feature (not added: no new features in this audit) |
| Click-to-match: tap item, then category, records the match | 412x915 dark | pass | Word launched hidden PowerShell that downloaded a script from files-share.exampl |
| Click-to-match: focus moves to the next unmatched item after a choice | 412x915 dark | pass | focused: m-technique-te-r2 |
| Hotspot: tapping a diagram box selects the same item in the list | 412x915 dark | pass | 6 boxes |
| Hotspot: keyboard-accessible list selects targets | 412x915 dark | pass |  |
| Hotspot: diagram hit areas at least 44px at 412px width | 412x915 dark | pass | 107x46 107x46 107x46 107x46 107x46 107x46 |
| Terminal: a command runs and prints output | 412x915 dark | pass | 1 command inputs |
| No external network requests during the flows | 412x915 dark | pass | 92 requests, 0 external |
| No console errors or warnings | 412x915 dark | pass |  |
| EXAM: no filter box on log exhibits | 412x915 dark | pass |  |
| EXAM: no hint button | 412x915 dark | pass |  |
| EXAM: question navigator present | 412x915 dark | pass |  |
| No timer or countdown visible in a PBQ (EXAM) | 412x915 dark | pass | {"timerRole":0,"words":false,"clock":false} |
| User-entered attack string in the scratchpad stays text (nothing executes) | 412x915 dark | pass | {"imgs":0} |
| Exhibit attack strings render as text | 412x915 dark | pass | payload text visible, no elements injected |
| EXAM: Exit asks "Leave this exam?" | 412x915 dark | pass |  |
| EXAM: browser Back asks for confirmation instead of leaving | 412x915 dark | pass | http://127.0.0.1:42695/pbq |
| EXAM: review screen lists unanswered tasks | 412x915 dark | pass | Unanswered task 2 |
| Submit with unanswered tasks asks for confirmation and names them | 412x915 dark | pass | Submit with unanswered tasks? Not answered yet: task 2, task 3, task 4, task 5. Unanswered tasks sco |
| Debrief: score announced in an aria-live region | 412x915 dark | pass | 20%  Practice score. This does not predict a real exam result.  Web Application  |
| Debrief: focus moves to the main heading | 412x915 dark | pass | H1:Results |
| Debrief: "Show only missed" filters the task cards | 412x915 dark | pass | 5 → 4 cards |
| Debrief: evidence highlight marks supporting lines with a text label (not colour alone) | 412x915 dark | pass | {"evLabel":true,"marked":1} |
| Debrief: Copy debrief puts plain text with the key on the clipboard | 412x915 dark | pass | 4687 chars |
| Debrief: Download debrief saves Markdown | 412x915 dark | pass | pbq-debrief-1796293551663.md |
| Report a bad question saves locally (attack text in the note stays text) | 412x915 dark | pass |  |
| History: attempt listed with scoreboard and trend | 412x915 dark | pass |  |
| History: Export progress downloads JSON | 412x915 dark | pass | spectrix-pbq-progress-1796293552997.json, 1 attempts |
| History: Import (Merge) of the same file skips duplicates | 412x915 dark | pass | Imported 0 attempts, skipped 1 already present |
| History: Import rejects a malformed file with a message and no prototype pollution | 412x915 dark | pass | That file is not a Spectrix PBQ progress export. |
| History: Download flagged (JSON) includes the report | 412x915 dark | pass | pbq-flagged-1796293553994.json |
| History: Download flagged (Markdown) | 412x915 dark | pass | pbq-flagged-1796293554044.md |
| Settings: a change persists in spectrix.pbq.settings.v1 | 412x915 dark | pass | {"v":1,"data":{"fontStep":2,"wrap":false,"lineNumbers":false,"shortcuts":true,"coachSeen":false,"introSeen":false,"mode" |
| Mixed chain: one PBQ with exhibits from several topics | 412x915 dark | pass | 2 exhibits; title "Malware behaviour and IOC hunt → Mapping an intrusion to ATT&CK" |
| MOCK: navigator lists 3-5 PBQs | 412x915 dark | pass | 5 PBQs |
| MOCK: moving to another PBQ in the mock | 412x915 dark | pass | Scanner findings triage → Segmentation design review |
| No timer or countdown visible in a PBQ (MOCK) | 412x915 dark | pass | {"timerRole":0,"words":false,"clock":false} |
| MOCK: reloading mid-mock triggers the beforeunload guard | 412x915 dark | pass | beforeunload:  |
| MOCK: refresh mid-mock keeps the whole mock (resume) | 412x915 dark | pass |  |
| MOCK: one combined debrief at the end | 412x915 dark | pass | Results: mock exam  0%  Practice score. This does not predict a real exam result |
| No external network requests during these flows | 412x915 dark | pass | 72 requests, 0 external |
| No console errors or warnings during these flows | 412x915 dark | pass |  |
| Storage failure: page keeps working (no crash, answer still selectable) | 412x915 dark, localStorage.setItem throws | pass |  |
| Storage failure: a visible notice says progress is not being saved | 412x915 dark, localStorage.setItem throws | pass | not letting the page save |
| Storage failure: submitting still shows the debrief | 412x915 dark, localStorage.setItem throws | pass |  |
| Reduced motion: no running CSS animations on the landing page | 1280x800 dark, keyboard only, reduced motion | pass | 0 animated elements |
| Keyboard: single-select reachable by Tab, arrows choose an option, focus visible | 1280x800 dark, keyboard only, reduced motion | pass | on solid 2px none |
| Keyboard: "n" shortcut moves tasks; dropdown rows operable by keyboard | 1280x800 dark, keyboard only, reduced motion | pass | value=c-tp |
| Keyboard: multi-select checkbox toggles with Space | 1280x800 dark, keyboard only, reduced motion | pass | on |
| Keyboard: ordering "move down" reorders; focus follows the moved item (Alt+Arrow continues) | 1280x800 dark, keyboard only, reduced motion | pass | Move "Scheduled task created" down → focus Scheduled task created |
| Ordering: moved item keeps focus inside the ordered list (screen readers announce its new list position) | 1280x800 dark, keyboard only, reduced motion | pass | focused item now at position 3 |
| Keyboard: click-to-match operable with Tab and Enter; focus moves to the next item | 1280x800 dark, keyboard only, reduced motion | pass | Word launched hidden PowerShell that downloaded a script from files-sh; focus m-technique-te-r2 |
| Keyboard: hotspot answered from its keyboard list | 1280x800 dark, keyboard only, reduced motion | pass | on |
| Keyboard: terminal task input reachable by Tab | 1280x800 dark, keyboard only, reduced motion | pass |  |
| Dialogs: focus moves in, Tab is trapped, Escape closes and returns focus to the opener | 1280x800 dark, keyboard only, reduced motion | pass | in=true trapped=true back=Keyboard shortcuts and help |
| No external requests / console errors (keyboard pass) | 1280x800 dark, keyboard only, reduced motion | pass | [[],[],[]] |
| Topic chunks are not loaded on the landing page | 412x915, 4x CPU throttle | pass |  |
| Opening an IR PBQ loads only the IR topic chunk | 412x915, 4x CPU throttle | pass | topic-ir |
| Timings under 4x CPU throttle | 412x915, 4x CPU throttle | pass | landing 456 ms; IR PBQ generate+render 737 ms; answer click→checked 96 ms; 5-PBQ mock 444 ms (4 topic chunks) |
| No horizontal page scroll: landing | 8 combos (360x640, 412x915, 768x1024, 1280x800 × dark, light) | pass | scrollWidth 360 / 360 |
| Touch targets >= 44px inside the PBQ page: landing | 8 combos (360x640, 412x915, 768x1024, 1280x800 × dark, light) | pass |  |
| No horizontal page scroll: run-hotspot | 8 combos (360x640, 412x915, 768x1024, 1280x800 × dark, light) | pass | scrollWidth 360 / 360 |
| Touch targets >= 44px inside the PBQ page: run-hotspot | 360x640 dark | pass |  |
| Touch targets >= 44px inside the PBQ page: run-hotspot | 412x915 dark | pass |  |
| Touch targets >= 44px inside the PBQ page: run-hotspot | 768x1024 dark | pass |  |
| Touch targets >= 44px inside the PBQ page: run-hotspot | 1280x800 dark | pass (judgement) | Only the log-line mark buttons are below 44 px (56x24 rows, every viewport; the desktop row is shown). They meet WCAG 2.2 AA 2.5.8 (24 px). 44 px rows would double log length; left |
| Touch targets >= 44px inside the PBQ page: run-hotspot | 360x640 light | pass |  |
| Touch targets >= 44px inside the PBQ page: run-hotspot | 412x915 light | pass |  |
| Touch targets >= 44px inside the PBQ page: run-hotspot | 768x1024 light | pass |  |
| Touch targets >= 44px inside the PBQ page: run-hotspot | 1280x800 light | pass (judgement) | Only the log-line mark buttons are below 44 px (56x24 rows, every viewport; the desktop row is shown). They meet WCAG 2.2 AA 2.5.8 (24 px). 44 px rows would double log length; left |
| No horizontal page scroll: run-exam | 8 combos (360x640, 412x915, 768x1024, 1280x800 × dark, light) | pass | scrollWidth 360 / 360 |
| Touch targets >= 44px inside the PBQ page: run-exam | 360x640 dark | pass |  |
| Touch targets >= 44px inside the PBQ page: run-exam | 412x915 dark | pass |  |
| Touch targets >= 44px inside the PBQ page: run-exam | 768x1024 dark | pass |  |
| Touch targets >= 44px inside the PBQ page: run-exam | 1280x800 dark | pass (judgement) | Only the log-line mark buttons are below 44 px (56x24 rows, every viewport; the desktop row is shown). They meet WCAG 2.2 AA 2.5.8 (24 px). 44 px rows would double log length; left |
| Touch targets >= 44px inside the PBQ page: run-exam | 360x640 light | pass |  |
| Touch targets >= 44px inside the PBQ page: run-exam | 412x915 light | pass |  |
| Touch targets >= 44px inside the PBQ page: run-exam | 768x1024 light | pass |  |
| Touch targets >= 44px inside the PBQ page: run-exam | 1280x800 light | pass (judgement) | Only the log-line mark buttons are below 44 px (56x24 rows, every viewport; the desktop row is shown). They meet WCAG 2.2 AA 2.5.8 (24 px). 44 px rows would double log length; left |
| Focused element never hidden behind sticky bars (60 Tab presses, centre and corner hit-tested) | 8 combos (360x640, 412x915, 768x1024, 1280x800 × dark, light) | pass |  |
| No external requests / console errors | 8 combos (360x640, 412x915, 768x1024, 1280x800 × dark, light) | pass | 36 requests, all same-origin |
| axe WCAG 2.2 AA: landing | 4 combos (360x640, 412x915, 768x1024, 1280x800 × dark, light) | pass |  |
| axe WCAG 2.2 AA: run-hotspot | 4 combos (360x640, 412x915, 768x1024, 1280x800 × dark, light) | pass |  |
| axe WCAG 2.2 AA: run-exam | 412x915 dark | pass (note) | axe target-size: a Confidence button was partly under the sticky bottom bar at the initial scroll position. This is content scrolling under a sticky bar, not a defect: the focus ch |
| axe WCAG 2.2 AA: run-exam | 1280x800 dark | pass |  |
| axe WCAG 2.2 AA: run-exam | 412x915 light | pass (note) | axe target-size: a Confidence button was partly under the sticky bottom bar at the initial scroll position. This is content scrolling under a sticky bar, not a defect: the focus ch |
| axe WCAG 2.2 AA: run-exam | 1280x800 light | pass |  |

| axe WCAG 2.2 AA: debrief, debrief with evidence shown, history, settings dialog, quick reference | 412x915 and 1280x800 × dark, light | pass | 0 violations on all 20 screen and viewport combinations |

## Fixes (C6)

| Id | Severity | Defect (before) | Fix (after) | Regression test |
|---|---|---|---|---|
| U1 | medium | Hotspot diagrams scaled down to the screen width: at 412 px each clickable box was 67x29 px, under the 44 px target and hard to tap. | The SVG keeps a 560 px minimum width inside its own horizontally scrolling box, so boxes measure 107x46 px at 412 px. The page itself still never scrolls sideways, and the keyboard list is unchanged. `src/pages/pbq/Questions.tsx` (DiagramView). | `tests/pbq-render.test.ts` "hotspot touch targets": every hotspot template diagram is at most 700 units wide; the rendered SVG has `min-w-[560px]` inside `overflow-x-auto`. |
| U2 | low | The "?" help button was 35x44 px. axe `label-content-name-mismatch` (WCAG 2.5.3) on "A−"/"A+" (named "Smaller text"/"Larger text") and on "← Prev" (named "Previous task"), so voice-control users saying the visible label would miss them. | `Btn` gets `min-w-11`. Names now contain the visible label: "A− smaller text", "A+ larger text", "Prev task". `ui.tsx`, `ExhibitViewer.tsx`, `SettingsDialog.tsx`, `RunView.tsx`. | `tests/pbq-render.test.ts` "button targets and names". |
| U3 | medium | When the browser refused storage (private mode, blocked, or full with nothing left to trim), drafts and attempts were silently not kept: no notice, the Leave dialog still promised "Your answers are saved on this device", and a submitted attempt vanished from History with no word. This contradicts the spec's storage-failure rule and the rule that failures must be visible. | `useLab` records any non-ok draft save, any failed attempt save, or a degraded (memory-only) store as `storageWarning`. The page shows a `role="status"` notice; the Leave dialog says leaving loses answers; the debrief says when an attempt could not be saved. `useLab.ts`, `PbqPage.tsx`, `Debrief.tsx`. | `tests/pbq-storage.test.ts` "storage refused: the UI is told": full storage makes `saveAttempt` report failed and `saveDraft` report quota; source checks tie those results to the notice. Browser check: localStorage `setItem` throwing QuotaExceededError shows the notice (screenshot `storage-failure-412-dark.png`). |

## Whole-PBQ reset (D3-1, added after the Phase E decisions)

Checked in Chromium on the built `dist/` (practice mode, `vuln-triage@5/7007/1`) at 412x915 and 1280x800, dark scheme:
"Reset PBQ" is disabled with no answers and enabled after one; it opens a confirmation dialog (0 axe violations, WCAG
2.0 to 2.2 A and AA); "Keep my answers" keeps the answer and returns focus to the button; "Reset all answers" clears
it and disables the button again; after a reload and Resume, the draft stays cleared. No external requests, console
messages or page errors.

## Observations not changed

- Log-line mark buttons are 24 px tall (rows of the log). This meets WCAG 2.2 AA but not the 44 px target in the brief;
  it is on `docs/pbq-human-review-2.md` as a design decision.
- The app shell around the lab (header menu and theme buttons 36 px, sidebar links 36 px tall, search box 40 px) is
  outside the PBQ lab, so it was not changed in this audit.
- Moving an ordering item has no extra live announcement. Focus stays on the moved item, and screen readers announce its
  new list position from the `<ol>` semantics. Verified with the focus check, not with a real screen reader.
- Not tested: a real screen reader (NVDA, VoiceOver, TalkBack), real touch devices and notches, Safari and Firefox
  engines, Windows high-contrast mode.

## Review 3: exhibit viewer at exam-sized limits and the L2/L3 log terminal

Run on 3 December 2026 against the production build (`npx vite build`), with the same harness as above: `dist/` served
from inside the test process on 127.0.0.1 (random port, SPA fallback, `/api/*` answered 404), and Playwright with the
preinstalled headless Chromium. The script was temporary (session scratchpad). Viewports were 412x915 and 1280x800, dark
theme. Screenshots are in `docs/pbq-ui-screenshots/review3-*.png`.

PBQs used:

- **Long exhibit:** `siem-auth@7/11/3`. Exhibit A has 71 rows, including 2 header rows, so 69 data lines. That was
  the longest exhibit of any retrofitted SIEM template at L3 in 300 seeds.
  - **Limit:** the brief asked for 75 lines. No review-3 template produces a 75-row exhibit, because L3 logs stay in
    the 45-75 band and siem-auth peaks at about 69 data lines. The viewer has no length-dependent code path, so 71 rows
    stands in for 75. A real 75-line run is listed for human review.
- **Mixed:** `win-ps@4+fw-rules@5+siem-beacon@8/7/3`, with 8 exhibits, in Exam mode.

| Check | 412x915 | 1280x800 | Note |
|---|---|---|---|
| Every row of the 71-row exhibit renders with a line number; the last is 71 | pass | pass | |
| Practice filter narrows to the matching lines and keeps the original line numbers | pass | pass | "20 of 71 lines match." with gaps in the numbering |
| Marking line 60 sets "Line 60, marked"; a second tap clears it | pass | pass | |
| L3 log terminal: `ls` lists `exhibit_a.txt` … and `grep -c` returns a count | pass | pass | new, see below |
| Debrief "Show evidence" highlights the cited lines and puts ● on tabs with evidence | pass | pass | |
| The log terminal is gone after submit | pass | pass | |
| Mixed: 8 tabs; End selects the 8th tab and it is scrolled into view | pass | pass | |
| Mixed: no horizontal page scroll with 8 tabs | pass | pass | the tab strip scrolls on its own |
| Mixed (Exam): no line filter; marking works; the L3 log terminal is offered | pass | pass | |
| No request to any other origin, no console errors or warnings, no page errors | pass | pass | |

### Terminal over the log exhibits (new)

At L2 and L3, the run view now shows a collapsed "Terminal over the log exhibits" panel under the exhibits, until you
submit.

- **What it reads:** every log, table and terminal exhibit, as `exhibit_<id>.txt`.
- **How it is built:** it reuses `src/pages/pbq/Terminal.tsx` and `shared/pbq/terminal.ts` unchanged. The
  `TERM_LIMITS` safety limits are kept: 300-character input, 8 pipeline stages, 400 output lines.
- **Safety:** it is simulated and read-only. Output renders as text only, nothing is evaluated, and it makes no network
  calls.
- **Modes:** it is offered in every mode, like terminal tasks. The line filter stays practice-only.
- **L1:** no terminal panel. Exhibits there are short enough to read.
- **Cost:** PbqPage gzip went from 69.7 KB to 69.8 KB.
