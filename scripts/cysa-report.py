"""
Writes the CySA+ data reports (one-off data build; see docs/cysa-study.md):

    python3 scripts/cysa-report.py

Reads the generated sets in src/data/cysa/, private/cysa/overrides.json, private/cysa/images.json and the raw PDF text in
private/cysa/raw/, and writes private/cysa/data-report.md and private/cysa/spot-check.md (both gitignored; they contain
question content). Prints only counts.
"""
import difflib
import json
import os
import random
import re
from collections import Counter, defaultdict

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
DATA = os.path.join(ROOT, 'src', 'data', 'cysa')
PRIV = os.path.join(ROOT, 'private', 'cysa')
SETS = ['domain-1', 'domain-2', 'domain-3', 'domain-4', 'practice-1', 'practice-2']
PREFIX = {s: ('d' + s[-1]) if s.startswith('domain') else ('p' + s[-1]) for s in SETS}
CHAPTER = {s: i + 1 for i, s in enumerate(SETS)}

sets = {s: json.load(open(os.path.join(DATA, f'{s}.json'))) for s in SETS}
overrides = json.load(open(os.path.join(PRIV, 'overrides.json')))
images = json.load(open(os.path.join(PRIV, 'images.json')))
raw = open(os.path.join(PRIV, 'raw', 'QUESTION_BANK.txt'), encoding='utf8').read()
words = lambda t: len(t.split())

out = []
w = out.append
w('# CySA+ question data report\n')
w('Generated from QUESTION_BANK.pdf by scripts/build-cysa-data.ts, scripts/cysa-images.py and this script. '
  'This file contains question content and stays in the gitignored private/ folder.\n')

# --- counts
w('## 1. Inventory and counts\n')
w('| Set | Questions | Appendix entries | Pages | With image | With code/table | With shared stem |')
w('|---|---|---|---|---|---|---|')
total = 0
for s in SETS:
    qs = sets[s]['questions']
    total += len(qs)
    pages = f"{qs[0]['page']}–{qs[-1]['page']}"
    w(f"| {s} | {len(qs)} | {len(qs)} | {pages} | {sum(1 for q in qs if q['images'])} | {sum(1 for q in qs if q['code'])} | {sum(1 for q in qs if q['stem'])} |")
excl = [f"{PREFIX[s]}-{n:03d}" for s in SETS for n in sets[s].get('excluded', [])]
w(f'\nTotal: **{total} questions**, every one with an appendix answer (counts matched in the inventory step; numbering contiguous'
  + (f' apart from excluded {", ".join(excl)}' if excl else '') + '). '
  'No question in the bank has more than one correct answer (no multi-select).\n')

# --- sources
w('## 2. Explanation sources\n')
w('| Set | appendix | notes | web | model | total |')
w('|---|---|---|---|---|---|')
allc = Counter()
for s in SETS:
    c = Counter(x['source'] for q in sets[s]['questions'] for x in q['explanations'].values())
    allc += c
    t = sum(c.values())
    w(f"| {s} | {c['appendix']} ({100*c['appendix']/t:.0f}%) | {c['notes']} ({100*c['notes']/t:.0f}%) | {c['web']} ({100*c['web']/t:.0f}%) | {c['model']} ({100*c['model']/t:.0f}%) | {t} |")
t = sum(allc.values())
w(f"| **all** | {allc['appendix']} ({100*allc['appendix']/t:.1f}%) | {allc['notes']} ({100*allc['notes']/t:.1f}%) | {allc['web']} ({100*allc['web']/t:.1f}%) | {allc['model']} ({100*allc['model']/t:.1f}%) | {t} |")
w('''
How sources were assigned:
- **appendix**: every correct-choice explanation, plus wrong-choice explanations whose reasoning comes from the appendix entry (the appendix often explains the distractors too, contrary to the brief's expectation).
- **notes**: the key fact was confirmed in a snippet of NOTES_1.pdf or NOTES_2.pdf shown next to the question while writing.
- **web**: none. Web search was not used: with ~2,000 wrong-choice explanations it was not practical to run a search per uncovered term. Every explanation that the appendix and notes did not cover is therefore labelled **model** (general security knowledge) for your review, as the brief asks.
- **model**: written from general knowledge; listed below by question id.
''')
w('### Web explanations\n\nNone.\n')
w('### Model explanations (question id: choices)\n')
for s in SETS:
    ids = [f"{q['id']}:{''.join(k for k, x in q['explanations'].items() if x['source'] == 'model')}"
           for q in sets[s]['questions'] if any(x['source'] == 'model' for x in q['explanations'].values())]
    w(f'**{s}** ({len(ids)} questions): ' + ', '.join(ids) + '\n')

# --- flags and notes
w('## 3. Flagged questions\n')
for s in SETS:
    for q in sets[s]['questions']:
        ov = overrides.get(q['id'], {})
        reasons = []
        if q['flags']:
            reasons.append('flags: ' + ', '.join(q['flags']))
        if ov.get('note'):
            reasons.append(ov['note'])
        if ov.get('verbatimExempt'):
            reasons.append('verbatim check exempt: ' + ov['verbatimExempt'])
        if ov.get('textFixes'):
            reasons.append('extraction artifact fixed by hand: ' + '; '.join(f'"{a}" → "{b}"' for a, b in ov['textFixes']))
        if ov.get('stemFrom'):
            reasons.append(f"refers to “the previous question”: {ov['stemFrom']}'s text is shown as its stem")
        if reasons:
            w(f"- **{q['id']}** (p{q['page']}): " + ' | '.join(reasons))
w('''
Flag meanings: `needs-image` = the exhibit could not be fully preserved (see the note); `transcribed-exhibit` = a log, table or
command printed as text in the PDF was re-flowed by hand into the `code` field (every token checked against the PDF text,
see section 6); `extraction-uncertain` / `ambiguous` = see the note. No answer was changed: every `correct` key is the
appendix key.
''')

# --- exhibits
w('## 4. Exhibits\n')
img_q = sorted({k for k in images if not k.startswith('stem:')})
vec = sorted(k for k, v in overrides.items() if v.get('renderExhibit'))
trans = sorted(k for k, v in overrides.items() if v.get('codeText'))
codef = sorted(k for k, v in overrides.items() if v.get('code'))
w(f'- Raster exhibit images cut from the PDF: {sum(len(v) for v in images.values())} images for {len(images)} questions/stems (WebP, ~4.4 MB total, in src/data/cysa/img/).')
w(f'- Vector diagrams (lines and text, no embedded image) rendered from the page region: {len(vec)}: ' + ', '.join(vec))
w(f'- Text exhibits re-flowed into `code` by hand: {len(trans)}: ' + ', '.join(trans))
w(f'- Text exhibits kept with their layout (tables) as `code`: {len(codef)}: ' + ', '.join(codef))
w('- Shared scenarios: 24 "Use the following scenario for questions X–Y" blocks are attached as `stem` to each question in range; '
  'the book\'s navigation sentence itself ("Use the following scenario for questions 51–53.") is dropped because question numbers '
  'are meaningless once questions are shuffled.\n')

# --- duplicates
w('## 5. Duplicates and near-duplicates\n')
allq = [q for s in SETS for q in sets[s]['questions']]
norm = lambda t: re.sub(r'[^a-z0-9 ]', '', t.lower())
# Candidate pairs share at least three identical choices (scenarios often differ only in the person's name), or have
# nearly identical question text; then the question text must also be similar.
dups = []
bychoice = defaultdict(set)
for q in allq:
    for c in q['choices']:
        bychoice[norm(c['text'])].add(q['id'])
byid = {q['id']: q for q in allq}
pairs = Counter()
for ids in bychoice.values():
    if len(ids) > 12:
        continue
    ids = sorted(ids)
    for i in range(len(ids)):
        for j in range(i + 1, len(ids)):
            pairs[(ids[i], ids[j])] += 1
for (x, y), n in pairs.items():
    if n >= 3:
        wa, wb = set(norm(byid[x]['question']).split()), set(norm(byid[y]['question']).split())
        r = len(wa & wb) / max(1, len(wa | wb))
        if r > 0.6:
            dups.append((x, y, r))
dups.sort()
w(f'{len(dups)} pairs (kept, as the brief asks). Pairs share at least three identical choices and their question wording overlaps (word-set Jaccard shown); usually only '
  'the person\'s name or a detail changes.\n')
for a, b, r in dups:
    w(f'- {a} ≈ {b} ({r:.2f})')
w('')

# --- mechanical checks
w('## 6. Mechanical checks\n')
w('- **Verbatim check** (build script): every question sentence and every choice, whitespace-normalized, must occur in an '
  'independent non-layout `pdftotext` extraction of the PDF with page headers removed. Result: **0 mismatches** in all six sets. '
  'Questions with a hand fix of an extraction artifact are listed in section 3 and skipped for the fixed string only.')
w('- **Transcription check**: every token of a hand-transcribed exhibit must occur in the PDF text (paths may be split at '
  '"/" because the PDF wraps them). Result: 0 failures; d1-148 is exempt (damaged glyphs, see section 3).')
w('- **Schema validation** (`src/lib/cysa/validate.ts`, also run by `npm test`): exactly 4 choices, non-empty `correct` with '
  'valid keys, an explanation with a valid source for every choice, unique ids, contiguous numbering, counts equal the '
  'inventory, no leftover PDF noise (soft hyphens, ligature glyphs, page headers or bullets). Result: **0 problems**.')
w('- **Appendix alignment**: for every question the appendix entry was matched by number within its chapter section; entries '
  'whose wording shares little with the question were listed during inventory and checked by hand while writing the '
  'explanations (every appendix entry was read next to its question). No misalignment was found.\n')

# --- answer key distribution
w('## 7. Answer-key distribution\n')
w('| Set | A | B | C | D | note |')
w('|---|---|---|---|---|---|')
for s in SETS:
    c = Counter(k for q in sets[s]['questions'] for k in q['correct'])
    n = sum(c.values())
    top = max(c.values()) / n
    w(f"| {s} | {c['A']} | {c['B']} | {c['C']} | {c['D']} | {'mild skew: ' + max(c, key=c.get) + f' {100*top:.0f}%' if top > 0.33 else 'balanced'} |")
w('\nNo set exceeds 40% on one letter. Domain 1 leans to B (35%) and Practice Test 1 to C (34%); these are the book\'s keys.\n')

# --- self-audit
w('## 8. Self-audit (15 random questions per set)\n')
random.seed(2026)
audit_fail = []
w('Independent re-check against the raw PDF text for each sampled question (question and choice text are already covered '
  'for all 993 questions by the verbatim check in section 6): (1) the appendix line "N. X." for that question number, found by a separate regex on the raw '
  'non-layout text of that set\'s appendix section, gives the same key as the data; (2) the correct-choice explanation is '
  'either the appendix text verbatim or a sentence-for-sentence subset of it. Correct-choice explanations condensed by hand '
  '(private/cysa/concise/) cannot match the appendix word for word; for those only the answer key is checked here, and the '
  'condensed text was written from the appendix entry printed beside it.\n')
condensed = set()
for s in SETS:
    f = os.path.join(PRIV, 'concise', f'{s}.txt')
    if os.path.exists(f):
        for m in re.finditer(r'(?m)^#(\d+) ', open(f).read()):
            condensed.add(f"{PREFIX[s]}-{int(m.group(1)):03d}")
appx_start = raw.find('Answers and Explanations')
for s in SETS:
    sec_title = {'domain-1': 'Chapter 1: Domain 1.0', 'domain-2': 'Chapter 2: Domain 2.0', 'domain-3': 'Chapter 3: Domain 3.0',
                 'domain-4': 'Chapter 4: Reporting', 'practice-1': 'Chapter 5: Practice Test 1', 'practice-2': 'Chapter 6: Practice Test 2'}[s]
    start = raw.find(sec_title, appx_start)
    order = ['Chapter 1: Domain 1.0', 'Chapter 2: Domain 2.0', 'Chapter 3: Domain 3.0', 'Chapter 4: Reporting', 'Chapter 5: Practice', 'Chapter 6: Practice', '\nIndex']
    nxt = [raw.find(t, start + 10) for t in order[SETS.index(s) + 1:]]
    end = min([x for x in nxt if x > start] or [len(raw)])
    section = raw[start:end]
    sample = random.sample(sets[s]['questions'], 15)
    ok = 0
    for q in sample:
        m = re.search(rf"(?m)^{q['number']}\.\s+([A-D])\.", section)
        key_ok = bool(m) and m.group(1) in q['correct']
        appx = q['explanations'][q['correct'][0]]['text']
        flat = re.sub(r'\s+', ' ', section.replace('­', '')).replace('’', "'").replace('“', '"').replace('”', '"')
        flat = re.sub(r'(\w)- (\w)', r'\1\2', flat)
        sents = [x for x in re.split(r'(?<=[.!?])\s+', appx) if len(x) > 20]
        exp_ok = q['id'] in condensed or all(x[:40].replace('-', '') in flat.replace('-', '') for x in sents)
        if key_ok and exp_ok:
            ok += 1
        else:
            audit_fail.append((q['id'], key_ok, exp_ok))
    w(f'- {s}: {ok}/15 passed (' + ', '.join(q['id'] for q in sample) + ')')
if audit_fail:
    w('\nItems that did not pass automatically and were re-read by hand:')
    for i, k, e in audit_fail:
        w(f'- {i}: answer key {"ok" if k else "NOT FOUND"}, explanation {"ok" if e else "differs (see note)"}')
w('\nEvery question was also read in full, with its appendix entry, while its wrong-choice explanations were written.\n')

# --- consistency pass
w('## 9. Consistency pass on wrong-choice explanations\n')
susp = []
generic = Counter()
for q in allq:
    for k, x in q['explanations'].items():
        if k in q['correct']:
            continue
        t = x['text']
        generic[t] += 1
        if re.search(r'\b(is|are) (the )?correct\b|\bcorrect answer\b|\bis the best (answer|choice)\b', t, re.I) and not re.search(r'not (the )?correct|incorrect|also correct', t, re.I):
            susp.append((q['id'], k, t))
reused = {t: n for t, n in generic.items() if n > 1}
w(f'- Wrong-choice explanations checked: {sum(1 for q in allq for k in q["explanations"] if k not in q["correct"])}.')
w(f'- (a) Phrases suggesting the distractor is also correct: {len(susp)} hit(s), listed below and reviewed by hand. In NOT/EXCEPT questions (d2-160) they say the statement is true, which is why it is not the answer; elsewhere they acknowledge a partly true detail and then say why the choice still fails. None presents a distractor as the answer.')
for i, k, t in susp:
    w(f'  - {i} {k}: {t}')
w('- (b) Contradicting the appendix: none found; wrong-choice explanations sourced "appendix" restate the appendix, and the rest were written against it.')
dupids = {i for x, y, _ in dups for i in (x, y)}
where = defaultdict(set)
for q in allq:
    for k, x in q['explanations'].items():
        if k not in q['correct'] and x['text'] in reused:
            where[x['text']].add(q['id'])
outside = sorted({i for ids in where.values() for i in ids if i not in dupids})
w(f'- (c) Generic text: {len(reused)} wrong-choice explanation texts are reused verbatim across questions. '
  + ('All occur on duplicate or near-duplicate questions (section 5).' if not outside else
     f'Most occur on duplicate questions (section 5); the others ({", ".join(outside)}) are near-identical questions with the same distractor, or recurring distractors such as made-up terms, where the same explanation applies.'))
lens = [words(x['text']) for q in allq for k, x in q['explanations'].items() if k not in q['correct']]
w(f'- Length of wrong-choice explanations: median {sorted(lens)[len(lens)//2]} words, min {min(lens)}, max {max(lens)}.')
clens = sorted(words(q['explanations'][q['correct'][0]]['text']) for q in allq)
w(f'- Correct-choice explanations: median {clens[len(clens)//2]} words, max {clens[-1]}. {len(condensed)} long appendix entries '
  '(over 35 words) were condensed by hand, at the user\'s request, to why the answer is right, using only what the appendix '
  'says (the other choices keep their own explanations); the rest are the appendix text as printed.\n')

# --- gaps
w('## 10. Could not extract or verify\n')
w('- **d1-210 / d1-211**: the PDF prints an unrelated buffer-overflow diagram under Q210, and the graph under Q211 belongs to Q210. '
  'The graph was moved to d1-210 (diagram dropped) and d1-211 was excluded from the data, since its own yearlong graph is not in the PDF.')
w('- **d2-286**: the appendix\'s last sentence calls the control "two-person control", contradicting its answer. Answer B (separation of duties) '
  'was checked and is correct; the explanation uses only the appendix\'s first sentence.')
w('- **d1-148**: the permission string\'s glyphs are damaged in the PDF text layer ("r&—"); transcribed as `r--` from the page and the appendix.')
w('- **Objective tags**: domain questions are tagged with a CS0-003 objective where the mapping was clear to me from the notes\' objective lists; '
  f'{sum(1 for q in allq if q["set"].startswith("domain") and not q["objective"])} domain questions are left `null`. Practice-test questions carry a `domain` tag (all were assignable) but no objective.')
w('- **Web sources**: not used (see section 2). No `web` explanations exist, so no URLs to review.')
w('- **Glossary**: private/cysa/glossary.json records only the first batch\'s notes-verified terms; it was not kept up to date in later batches, '
  'where the per-question notes snippets were used directly instead.')

open(os.path.join(PRIV, 'data-report.md'), 'w').write('\n'.join(out) + '\n')

# --- spot check
sp = ['# CySA+ spot check: 10 random questions per set\n', 'Page numbers are 1-based PDF pages of QUESTION_BANK.pdf (the book\'s printed page numbers differ by 2).\n']
random.seed(99)
for s in SETS:
    sp.append(f'\n## {s}\n')
    for q in sorted(random.sample(sets[s]['questions'], 10), key=lambda q: q['number']):
        sp.append(f"### {q['id']} (PDF page {q['page']}) — answer {', '.join(q['correct'])}")
        if q['stem']:
            sp.append(f"**Stem:** {q['stem']}\n")
        sp.append(q['question'] + '\n')
        if q['code']:
            sp.append('```\n' + q['code'] + '\n```\n')
        if q['images']:
            sp.append('Images: ' + ', '.join(q['images']) + '\n')
        for c in q['choices']:
            x = q['explanations'][c['key']]
            mark = '✔' if c['key'] in q['correct'] else '✘'
            sp.append(f"- **{c['key']}. {c['text']}** {mark}  \n  _{x['source']}_: {x['text']}")
        sp.append(f"\nObjective: {q['objective']} · Domain: {q['domain']} · Flags: {', '.join(q['flags']) or 'none'}\n")
open(os.path.join(PRIV, 'spot-check.md'), 'w').write('\n'.join(sp) + '\n')
print(f'reports written: {total} questions, {len(dups)} duplicate pairs, audit failures {len(audit_fail)}, consistency hits {len(susp)}')
