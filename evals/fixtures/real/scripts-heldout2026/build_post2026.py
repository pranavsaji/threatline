"""Build post2026.json from the raw sources downloaded by fetch_sources.py.
usage: python3 -I build_post2026.py <rawdir> <outdir> [cap]

cap: most characters of input per design (default 12000, the cap the set was collected with; 30000 is what
production reads of one page, packages/core/src/context/normalize.ts MAX_PARTS).

Checks (the build fails on any of them):
- every configured removal is found in the kept text;
- every expected quote appears verbatim (whitespace-normalised) in the section named by quote_from;
- every STRIDE label is known, ids are unique, inputs are at least 100 chars;
- 5-gram leak check: no 5-word sequence of a quote appears in the input.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kepinput import build as kep_build, CAP
from docinput import build_doc, section_text
from post2026_config import CASES, REMOVALS_LONG, END_LONG

STRIDE = {"Spoofing", "Tampering", "Repudiation", "InformationDisclosure", "DenialOfService", "ElevationOfPrivilege"}
raw, outdir = sys.argv[1:3]
cap = int(sys.argv[3]) if len(sys.argv) > 3 else CAP
norm = lambda s: re.sub(r'\s+', ' ', s).strip()


def ngrams(s, n=5):
    w = re.findall(r"[a-z0-9`'._/-]+", s.lower())
    return {' '.join(w[i:i + n]) for i in range(len(w) - n + 1)}


def cut_note(cut, dropped, kind):
    parts = []
    if dropped:
        parts.append('Dropped sections by heading rule: ' + '; '.join(dropped) + '.')
    if cut:
        parts.append('Input capped at %d chars, cut at %s.' % (cap, cut))
    elif kind == 'kep':
        parts.append('Whole Summary/Motivation/Proposal/Design Details fit under the cap.')
    else:
        parts.append('All kept sections fit under the cap.')
    return ' '.join(parts)


errors = []
out = []
leak_report = []
for i, c in enumerate(CASES, 1):
    cid = 'post2026-%03d' % i
    t = open(os.path.join(raw, c['local']), encoding='utf-8', errors='replace').read()
    c = {**c, 'removals': list(c['removals']) + (REMOVALS_LONG.get(c['local'], []) if cap > CAP else [])}
    if c['kind'] == 'kep':
        inp, dropped, missing, cut = kep_build(t, c['removals'], cap=cap, extra_drop=c.get('drop_headings', ()))
        sec = section_text(t, 'md', c['quote_from'])
    else:
        inp, dropped, missing, cut = build_doc(t, c['kind'], c['removals'], extra_drop=c.get('drop_headings', ()),
                                               start_at=c.get('start_at'), cap=cap)
        sec = section_text(t, c['kind'], c['quote_from'])
    if missing:
        errors.append((cid, 'removal not found', [m[:80] for m in missing]))
    if cap > CAP and c['local'] in END_LONG:
        k = inp.rfind(END_LONG[c['local']])
        if k < 0:
            errors.append((cid, 'reviewed end not found', END_LONG[c['local']][:60]))
        else:
            inp, cut = inp[:k + len(END_LONG[c['local']])], 'the last passage the leak reviewer read'
    if not sec.strip():
        errors.append((cid, 'quote section not found', c['quote_from']))
    ns = norm(sec)
    for e in c['expected']:
        if norm(e['quote']) not in ns:
            errors.append((cid, 'quote not in security section', e['quote'][:90]))
        if e['stride'] not in STRIDE:
            errors.append((cid, 'bad stride', e['stride']))
    if len(inp.strip()) < 100:
        errors.append((cid, 'input too short', len(inp)))
    ig = ngrams(inp)
    leaks = []
    for e in c['expected']:
        ov = ngrams(e['quote']) & ig
        if ov:
            leaks.append((e['title'], sorted(ov)[:6]))
    if leaks:
        errors.append((cid, '5-gram leak', leaks))
    leak_report.append((cid, len(c['expected']), len(leaks)))

    notes = []
    if c['removals']:
        notes.append('%d sentence(s)/passage(s) removed from kept sections because they stated a ground-truth risk or its mitigation.' % len(c['removals']))
    if c.get('drop_headings'):
        notes.append('Also dropped subsection(s): ' + '; '.join(c['drop_headings']) + '.')
    if c['notes_extra']:
        notes.append(c['notes_extra'])
    notes.append(cut_note(cut, dropped, c['kind']))
    if c['excluded_risks']:
        notes.append('Risks in the section not used as ground truth: ' + c['excluded_risks'])
    notes.append('Creation: ' + c['creation_evidence'])

    case = {
        'id': cid,
        'source_url': c['source_url'],
        'license': c['license'],
        'domain': c['domain'],
        'summary': c['summary'],
        'input': inp,
        'expected': c['expected'],
        'notes': ' '.join(notes),
    }
    for k in ('kep', 'kep_url', 'kep_pr', 'draft', 'datatracker_url'):
        if k in c:
            case[k] = c[k]
    case['source_kind'] = c['kind']
    case['creation_date'] = c['creation_date']
    case['length'] = len(inp)
    if case['creation_date'] < '2026-03-01':
        errors.append((cid, 'created before 2026-03-01', case['creation_date']))
    out.append(case)
    print('%s %-5s %-48s len=%5d risks=%d cut=%s' % (cid, c['kind'], c['local'], len(inp), len(c['expected']), cut))

if len({c['id'] for c in out}) != len(out):
    errors.append(('*', 'repeated id', ''))
if errors:
    for e in errors:
        print('ERROR', e)
    sys.exit(1)
json.dump(out, open(os.path.join(outdir, 'post2026.json'), 'w'), indent=2, ensure_ascii=False)
print('leak check: %d cases, 0 quote 5-grams found in any input' % len(leak_report))
print('wrote', len(out), 'cases,', sum(len(c['expected']) for c in out), 'expected risks')
