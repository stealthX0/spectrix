"""
Extracts the exhibit images of the CySA+ question bank (one-off data build; see docs/cysa-study.md).

    python3 scripts/cysa-images.py

Reads private/cysa/QUESTION_BANK.pdf and private/cysa/parsed.json (written by `build-cysa-data.ts --dump`), finds every
raster image on the question pages, assigns it to the question whose number appears last above it, crops it out of a
150 dpi page render, and writes src/data/cysa/img/<id>-<n>.webp (gitignored) plus private/cysa/images.json
({id: [file, ...]}). Requires pdfplumber and Pillow. Prints only ids and counts, never question text.
"""
import json
import os
import re
import sys

import pdfplumber

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
PRIV = os.path.join(ROOT, 'private', 'cysa')
OUT = os.path.join(ROOT, 'src', 'data', 'cysa', 'img')
PREFIX = {'domain-1': 'd1', 'domain-2': 'd2', 'domain-3': 'd3', 'domain-4': 'd4', 'practice-1': 'p1', 'practice-2': 'p2'}
DPI = 150

parsed = json.load(open(os.path.join(PRIV, 'parsed.json')))
# First page of each set and the page each question starts on.
starts = []  # (page, set, number)
for s, qs in parsed.items():
    for q in qs:
        starts.append((q['page'], s, q['number']))
# Shared scenarios: "stem:<set>:<first question>" -> page of its first question.
STEM_INTRO = re.compile(r'^\s*(?:Use the .*?questions|Questions|Refer to the image shown here for questions)\s+(\d+)\s*(?:–|-|and|through)\s*(\d+)\b')
stem_pages = {}
for s, qs in parsed.items():
    for q in qs:
        st = q.get('stem')
        if st and st['from'] == q['number']:
            stem_pages['stem:' + st['key']] = q['page']
first_page = {s: min(q['page'] for q in qs) for s, qs in parsed.items()}
last_question_page = max(q['page'] for qs in parsed.values() for q in qs)
last_page = max(q['page'] for qs in parsed.values() for q in qs) + 2

os.makedirs(OUT, exist_ok=True)
images = {}
pdf = pdfplumber.open(os.path.join(PRIV, 'QUESTION_BANK.pdf'))
current = None  # (set, number) of the last question seen
order = sorted(starts)
for pno in range(1, last_page + 1):
    page = pdf.pages[pno - 1]
    # Question numbers in the left margin on this page, top to bottom.
    nums = []
    for w in page.extract_words():
        m = re.fullmatch(r'(\d{1,3})\.', w['text'])
        if m and w['x0'] < 100:
            nums.append((w['top'], int(m.group(1))))
    on_page = [(s, n) for (p, s, n) in order if p == pno]
    # Pair the margin numbers with the parsed question starts of this page (same order).
    tops = []
    expect = [n for (_, n) in on_page]
    i = 0
    for top, n in sorted(nums):
        if i < len(expect) and n == expect[i]:
            tops.append((top, on_page[i]))
            i += 1
    # A shared-scenario intro is a pseudo-question: images under it belong to the scenario.
    for line in page.extract_text_lines():
        m = STEM_INTRO.match(line['text'])
        if not m:
            continue
        for key, qpage in stem_pages.items():
            if key.endswith(':' + m.group(1)) and 0 <= qpage - pno <= 2:
                tops.append((line['top'], ('stem', key)))
    tops.sort(key=lambda t: t[0])
    if i != len(expect):
        print(f'page {pno}: matched {i} of {len(expect)} question numbers', file=sys.stderr)
    # Chapter title pages (between two sets, no questions) carry decorative art, not exhibits.
    is_title = not on_page and any(first_page[s] - 4 < pno < first_page[s] for s in parsed if s != 'domain-1')
    for img in page.images:
        if is_title:
            continue
        w, h = img['x1'] - img['x0'], img['bottom'] - img['top']
        if w < 40 or h < 10:
            continue
        # Pages after the last question (the Appendix title page) carry decorative art only.
        if pno > last_question_page:
            continue
        owner = current
        for top, key in tops:
            if top < img['top']:
                owner = key
        if owner is None:
            continue
        s, n = owner
        qid = n if s == 'stem' else f'{PREFIX[s]}-{n:03d}'
        files = images.setdefault(qid, [])
        name = f"{qid.replace('stem:', 'stem-').replace(':', '-')}-{len(files) + 1}.webp"
        bbox = (max(0, img['x0']), max(0, img['top']), min(page.width, img['x1']), min(page.height, img['bottom']))
        page.crop(bbox).to_image(resolution=DPI).original.convert('RGB').save(os.path.join(OUT, name), 'WEBP', quality=82, method=6)
        files.append(name)
    real = [t for t in tops if t[1][0] != 'stem']
    if tops:
        current = tops[-1][1]

# Vector exhibits (diagrams drawn with lines and text, no raster image): overrides.json marks them with
# "renderExhibit": true. The region between the end of the question prose and choice A is rendered as an image.
overrides = json.load(open(os.path.join(PRIV, 'overrides.json')))
by_id = {f"{PREFIX[s]}-{q['number']:03d}": q for s, qs in parsed.items() for q in qs}
for key, ov in overrides.items():
    if not ov.get('renderExhibit'):
        continue
    if key.startswith('stem:'):
        _, s, n = key.split(':')
        q = parsed[s][int(n) - 1]
        pno = q['page'] if 'pageOverride' not in ov else ov['pageOverride']
    else:
        q = by_id[key]
        pno = ov.get('pageOverride', q['page'])
    page = pdf.pages[pno - 1]
    lines = page.extract_text_lines()
    col_left = min(l['x0'] for l in lines)
    right = max(l['x1'] for l in lines)
    # Start: below the question number line of this question (or page top); end: the choice "A." line after it.
    start_top = 0
    if not key.startswith('stem:'):
        for l in lines:
            if re.match(rf"^{q['number']}\.\s", l['text']):
                start_top = l['top']
                break
    else:
        for l in lines:
            if STEM_INTRO.match(l['text']):
                start_top = l['top']
                break
    end = next((l['top'] for l in lines if l['top'] > start_top and re.match(r'^A\.\s', l['text'])), None)
    if ov.get('afterChoices'):
        # The figure is printed after choice D: crop from below choice D to the next question (or page end).
        dline = next(l for l in lines if l['top'] > start_top and re.match(r'^D\.\s', l['text']))
        nxt = next((l['top'] for l in lines if l['top'] > dline['bottom'] and re.match(r'^\d{1,3}\.\s', l['text'])), page.height - 24)
        qid = key
        name = f'{qid}-v.webp'
        page.crop((col_left - 6, dline['bottom'] + 2, right + 6, nxt - 4)).to_image(resolution=DPI).original.convert('RGB').save(os.path.join(OUT, name), 'WEBP', quality=82, method=6)
        images.setdefault(key, []).append(name)
        continue
    if key.startswith('stem:'):
        end = next((l['top'] for l in lines if l['top'] > start_top and re.match(rf"^{int(key.split(':')[2])}\.\s", l['text'])), page.height - 40)
    if end is None:
        # The choices are on the next page: the exhibit runs to the bottom of this one.
        end = page.height - 24
    # The prose is one contiguous paragraph from the question number down; the exhibit starts after its first gap.
    block = [l for l in lines if start_top <= l['top'] < end]
    top = start_top
    for l in block:
        if l['top'] - top > 8 and l is not block[0]:
            break
        top = l['bottom']
    top += 4
    if ov.get('cropUntilText'):
        end = next((l['top'] for l in lines if l['top'] > top and l['text'].startswith(ov['cropUntilText'])), end)
    top = ov.get('cropTop', top)
    bottom = ov.get('cropBottom', end - 4)
    qid = key.replace('stem:', 'stem-').replace(':', '-') if key.startswith('stem:') else key
    name = f'{qid}-v.webp'
    page.crop((col_left - 6, top, right + 6, bottom)).to_image(resolution=DPI).original.convert('RGB').save(os.path.join(OUT, name), 'WEBP', quality=82, method=6)
    images.setdefault(key, []).append(name)

# Images the PDF prints under the wrong question ("imagesTo": "<id>") are moved and renamed to that question; images of
# excluded questions ("exclude") are deleted.
for key, ov in overrides.items():
    tgt = ov.get('imagesTo')
    if not tgt or key not in images:
        continue
    for f in images.pop(key):
        files = images.setdefault(tgt, [])
        name = f'{tgt}-{len(files) + 1}.webp'
        os.replace(os.path.join(OUT, f), os.path.join(OUT, name))
        files.append(name)
for key, ov in overrides.items():
    if ov.get('exclude'):
        for f in images.pop(key, []):
            os.remove(os.path.join(OUT, f))

json.dump(images, open(os.path.join(PRIV, 'images.json'), 'w'), indent=1)
total = sum(len(v) for v in images.values())
size = sum(os.path.getsize(os.path.join(OUT, f)) for v in images.values() for f in v)
print(f'{total} images for {len(images)} questions, {size // 1024} KiB')
