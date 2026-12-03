# PBQ lab: manual QA checklist

Second audit (3 December 2026): 22 items were verified with real-browser automation (Playwright and headless
Chromium) and removed from this list; their results are in `docs/pbq-ui-verification.md`. The items left still need a person, a real device or a screen reader:
notches, text zoom, VoiceOver/TalkBack/NVDA, on-screen keyboards, finger and pen drag, iOS select zoom and stale-chunk
reload.

Automated checks ran in Node (unit, property and render tests) and a scripted headless-Chromium smoke run of the built app
(360 px and 1280 px: landing, sample, a topic, Mixed, exit + resume card, exam via URL params, review screen, History,
starting a mock; no console errors, no external requests, no horizontal scroll). A second scripted run covered the
terminal question type (commands, typed answer scored correct), the quick reference with its filter, and ordering by
mouse drag, at 360 px and 1280 px. Everything below still needs a person,
on real devices and assistive technology.

## Layout and theme
- [ ] Safe-area insets on a notched phone (bottom bar padding).
- [ ] Text zoom 200%: no clipped controls.

## Keyboard and screen reader
- [ ] Shortcuts n / p / f / 1-9 / ? work and are ignored while typing in the filter, scratchpad, code box or a select.
- [ ] VoiceOver / TalkBack / NVDA basics: option labels, "Select N" text, answered/flagged state in the navigator, score announced after submit.

## Question types
- [ ] Dropdown per row: native select on touch devices, 16 px font (no zoom on iOS).
- [ ] Ordering: Up/Down buttons by tap; Alt+Up/Down on a focused item; "Keep this order as my answer".
- [ ] Ordering by drag: drag the ⠿ handle with a finger on a phone and with a pen; the page does not scroll while dragging; the drop position matches the highlighted row.
- [ ] Terminal: on-screen keyboard does not cover the command line; Up/Down recall history; long lines scroll inside the terminal; quotes and pipes work; `help` and `clear`; the n/p/f shortcuts are ignored while typing a command; the terminal disappears after submit and the debrief shows the typed answer against the key.

## Modes and flow
- [ ] Back button during an exam or mock asks for confirmation; in-app sidebar links too; closing the tab warns.
- [ ] Close and reopen the browser mid-PBQ (within 24 h): Resume works; after 24 h the draft is discarded with a message.
- [ ] After submit the PBQ is read-only; Next / Harder / Easier / Retry weak / Replay / Mock work; Replay is labelled and not counted.
- [ ] Copy debrief, Download debrief (Markdown), Copy code; pasting the code on the landing page reproduces the same PBQ.
- [ ] URL params: `/pbq?topic=siem&mode=exam&level=3`, `/pbq?code=...`; invalid values show a notice and are ignored.
- [ ] Adaptive suggestion after two results > 85% (or < 50%) at the same level; dismissible.
- [ ] Session check-in after every third counted PBQ; "New session" resets covered topics.
- [ ] Two tabs open: finishing a PBQ in one refreshes History/landing in the other.
- [ ] Simulate a stale chunk (deploy while the page is open): "Could not load, tap to reload" appears instead of a blank page.
- [ ] Landing: "How to use this lab" opens a dialog (unofficial, PBQ-style only, no Reporting and Communication, scores do not predict, verify content); Escape and the close button work; focus returns to the button.
- [ ] Results screen shows "Content version" (template id and version) next to the code, at 360 px without overflow.
- [ ] Each debrief task has "Report a bad question" and "Report inaccuracy"; the dialog title and help text differ; after saving, the task shows "Reported".
- [ ] History shows the count of reports by category; the JSON and Markdown downloads include the category and content version.
- [ ] New template vuln-controls (Vulnerability topic): dropdowns for function, type and risk responses render at 360 px; L3 shows the table plus the plan excerpt.
