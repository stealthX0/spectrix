# PBQ lab: manual QA checklist

Automated checks ran in Node (unit, property and render tests) and a scripted headless-Chromium smoke run of the built app
(360 px and 1280 px: landing, sample, a topic, Mixed, exit + resume card, exam via URL params, review screen, History,
starting a mock; no console errors, no external requests, no horizontal scroll). A second scripted run covered the
terminal question type (commands, typed answer scored correct), the quick reference with its filter, and ordering by
mouse drag, at 360 px and 1280 px. Everything below still needs a person,
on real devices and assistive technology.

## Layout and theme
- [ ] 360 px and 412 px wide phones (portrait): landing, PBQ screen (Exhibits | Tasks switch, sticky bottom bar), debrief, History. No horizontal page scroll; exhibits scroll horizontally inside their box.
- [ ] Tablet and desktop: two columns scroll independently; the bottom bar never hides the focused control.
- [ ] Safe-area insets on a notched phone (bottom bar padding).
- [ ] Dark theme contrast (the app has one dark theme). Light mode: not applicable until the app has one.
- [ ] `prefers-reduced-motion`: skeleton pulse stops; nothing else animates.
- [ ] Text zoom 200%: no clipped controls.

## Keyboard and screen reader
- [ ] Exhibit tabs: Tab reaches the active tab only; Left/Right/Home/End move between tabs; each panel is announced as "Exhibit X: title".
- [ ] Focus moves to the main heading when a PBQ loads, when Review opens and when the debrief opens.
- [ ] Shortcuts n / p / f / 1-9 / ? work and are ignored while typing in the filter, scratchpad, code box or a select.
- [ ] Dialogs (reset, hint, submit, leave, settings, report) trap focus, close on Escape and restore focus.
- [ ] VoiceOver / TalkBack / NVDA basics: option labels, "Select N" text, answered/flagged state in the navigator, score announced after submit.
- [ ] Visible focus ring on every control; sticky bars never cover the focused item.

## Question types
- [ ] Single and multi select (radio/checkbox, "Select N").
- [ ] Dropdown per row: native select on touch devices, 16 px font (no zoom on iOS).
- [ ] Click-to-match: tap an item then a category; Clear works; keyboard only works.
- [ ] Ordering: Up/Down buttons by tap; Alt+Up/Down on a focused item; "Keep this order as my answer".
- [ ] Ordering by drag: drag the ⠿ handle with a finger on a phone and with a pen; the page does not scroll while dragging; the drop position matches the highlighted row.
- [ ] Terminal: on-screen keyboard does not cover the command line; Up/Down recall history; long lines scroll inside the terminal; quotes and pipes work; `help` and `clear`; the n/p/f shortcuts are ignored while typing a command; the terminal disappears after submit and the debrief shows the typed answer against the key.
- [ ] Quick reference: button only in Practice; filter, Escape and focus return work; screen reader reads the definition list sensibly.
- [ ] Hotspot: tap diagram boxes (≥ 44 px) and use the list below the diagram; both stay in sync.
- [ ] Line marks: tap a line number to mark/unmark (◆); marks survive a refresh.
- [ ] Copy button copies; if clipboard access is blocked, the exhibit text is selected instead.
- [ ] Practice filter keeps original line numbers and marks matches with ▸; Exam has no filter.

## Modes and flow
- [ ] Practice: hints ask for confirmation, cost 10%, cannot be undone by Reset or refresh.
- [ ] Exam: no hints, no filter; navigator and Review list unanswered/flagged; submit confirmation names unanswered tasks.
- [ ] Mock: 3-5 PBQs from 3+ topics; navigator across PBQs; one combined debrief; History groups the attempts.
- [ ] Back button during an exam or mock asks for confirmation; in-app sidebar links too; closing the tab warns.
- [ ] Refresh mid-PBQ and mid-mock: the Resume card restores answers, marks, scratchpad, flags, hints and position.
- [ ] Close and reopen the browser mid-PBQ (within 24 h): Resume works; after 24 h the draft is discarded with a message.
- [ ] After submit the PBQ is read-only; Next / Harder / Easier / Retry weak / Replay / Mock work; Replay is labelled and not counted.
- [ ] Debrief: "Show only missed", "Show evidence" and walkthrough "Highlight lines" mark lines with an underline and a text label.
- [ ] Copy debrief, Download debrief (Markdown), Copy code; pasting the code on the landing page reproduces the same PBQ.
- [ ] URL params: `/pbq?topic=siem&mode=exam&level=3`, `/pbq?code=...`; invalid values show a notice and are ignored.
- [ ] Adaptive suggestion after two results > 85% (or < 50%) at the same level; dismissible.
- [ ] Session check-in after every third counted PBQ; "New session" resets covered topics.
- [ ] History: scoreboards, trend line, weak concepts, export/import (Merge and Replace), flagged downloads, Clear all (confirmation).
- [ ] Two tabs open: finishing a PBQ in one refreshes History/landing in the other.
- [ ] Storage blocked (private mode with storage disabled): the lab still works for the session.
- [ ] Simulate a stale chunk (deploy while the page is open): "Could not load, tap to reload" appears instead of a blank page.
- [ ] Landing: "How to use this lab" opens a dialog (unofficial, PBQ-style only, no Reporting and Communication, scores do not predict, verify content); Escape and the close button work; focus returns to the button.
- [ ] Results screen shows "Content version" (template id and version) next to the code, at 360 px without overflow.
- [ ] Each debrief task has "Report a bad question" and "Report inaccuracy"; the dialog title and help text differ; after saving, the task shows "Reported".
- [ ] History shows the count of reports by category; the JSON and Markdown downloads include the category and content version.
- [ ] New template vuln-controls (Vulnerability topic): dropdowns for function, type and risk responses render at 360 px; L3 shows the table plus the plan excerpt.
