# CySA+ Study

A static quiz for CompTIA CySA+ (CS0-003) under **Library → CySA+ Study** (`/cysa`): four domain quizzes and two full practice
tests, with an explanation for every choice. It makes no network calls besides loading the app's own bundled data and
images, keeps progress only in the browser's `localStorage`, and has no timer or time limit.

## Where the data lives

The questions come from a licensed question-bank PDF. The generated data is committed so the git-based deploy
(Cloudflare Workers Builds) ships it; the source PDFs and working files are not. **Keep this repository private** while
`src/data/cysa/` is in it.

| Path | Contents | In git? |
|---|---|---|
| `private/cysa/` | Source PDFs, raw text, the explanations written for each choice (`authored/`), exhibit overrides, progress, reports | No (gitignored) |
| `src/data/cysa/` | Generated JSON per set, `index.json`, exhibit images (`img/`) | Yes |

Without `src/data/cysa/` the app still builds and the CySA+ page shows **"Question data not installed on this build"**.

## Rebuilding the data

Requirements: Node 20+, `pdftotext` (poppler-utils), Python 3 with `pdfplumber` and `Pillow`.

1. Put `QUESTION_BANK.pdf`, `NOTES_1.pdf` and `NOTES_2.pdf` in `private/cysa/`, together with the `authored/` folder and
   `overrides.json` from the previous build (they hold the hand-written explanations and exhibit fixes; they cannot be
   regenerated automatically).
2. `npx tsx scripts/build-cysa-data.ts --inventory`: checks the text layer, counts questions per set and appendix entries,
   and stops with `INVENTORY MISMATCH` if they differ.
3. `npm run data:cysa:images`: cuts exhibit images (raster screenshots, and vector diagrams listed with `renderExhibit` in
   `overrides.json`) into `src/data/cysa/img/` and writes `private/cysa/images.json`.
4. `npm run data:cysa`: parses the PDF, merges explanations and overrides, runs the verbatim check against an independent
   text extraction and the schema validator, and writes the sets. Sets that fail validation are not written.
5. `npm run data:cysa:report`: writes `private/cysa/data-report.md` and `private/cysa/spot-check.md`.

Other commands: `--show <set> <from> <to>` prints a batch for writing explanations (with matching notes snippets);
`--progress` updates `private/cysa/progress.json`.

### Authored explanations

`private/cysa/authored/<set>/*.txt`, one block per question:

```
#17 o=1.2 d=3 f=ambiguous
A n|What this choice is and why it does not answer this question.
B m|...
```

Source letters: `a` appendix, `n` notes, `w <url>` web, `m` model (general knowledge, for review). The correct choice uses
the appendix explanation unless a line is given for it (a lightly tightened appendix text). `o=` sets the objective,
`d=` the domain (practice tests), `f=` flags.

`private/cysa/concise/<set>.txt` holds concise correct-answer explanations, one per line (`#17 text`), merged over the
correct choice: long appendix entries condensed to why that answer is right, using only what the appendix says (so the
source stays `appendix`). `private/cysa/dump-long.py <set>` lists the correct-answer explanations over 35 words.

### Overrides (`private/cysa/overrides.json`, keyed by question id or `stem:<set>:<first question>`)

`prose` (body lines that are question text), `code` (line ranges kept as a monospace exhibit), `codeText` (exhibit
re-flowed by hand; every token is checked against the PDF), `renderExhibit` (+ `pageOverride`, `cropTop`, `cropBottom`,
`cropUntilText`, `afterChoices`), `stem` / `stemFrom`, `textFixes` (hand-fixed extraction artifacts), `trimChoice`,
`flags`, `note`, `verbatimExempt`, `exclude` (leave a question out; its number stays as a gap, listed in the set's
`excluded`), `imagesTo` (move images the PDF prints under the wrong question).

## Data schema

Each `src/data/cysa/<set>.json` is a `SetFile` (`src/lib/cysa/types.ts`): `{ set, title, version, questions }`, where
`version` is a hash of the set's content and `excluded` (optional) lists question numbers left out. A question has `id` (`d1-017`), `set`, `number`, `stem` (shared scenario or
null), `question`, `code` (monospace exhibit or null), `images`, four `choices` (`{ key: 'A'..'D', text }`), `correct`
(array of keys, from the PDF's appendix only), `explanations` (per key: `text`, `source`
`appendix|notes|web|model`, `url` for web), `objective` (`"2.3"` or null), `domain` (1–4 or null), `flags` and `page`
(1-based PDF page). `index.json` lists `{ set, title, count, version }` per set.

All question content is rendered as React text, never as HTML.

## Feature flag

`CYSA_STUDY_ENABLED` in `src/config.ts` switches the nav entry and the `/cysa` routes on or off.

## Progress storage

`localStorage` only: `spectrix.cysa.attempt.<set>` (the in-progress attempt, saved after every action, including active
time) and `spectrix.cysa.history.<set>` (the last 20 finished attempts, listed under "Past attempts" on each quiz's setup page). Each attempt stores the set's data version; if
the data changes, an unfinished attempt is discarded with a message and past results stay readable. "Clear CySA+
progress" on the landing page removes all `spectrix.cysa.*` keys.

## Tests

`tests/cysa-quiz.test.ts` (quiz logic and persistence), `tests/cysa-render.test.ts` (text-only rendering, grid, labels) and
`tests/cysa-data.test.ts` (schema checks on every installed set; skipped when the data is absent).
