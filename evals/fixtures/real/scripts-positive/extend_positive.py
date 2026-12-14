"""Extend positive.json's KEP inputs that the 12,000-character cap cut short to 30,000 characters (what production
reads of one page). The positive set's original builder was never committed (README.md), so this does not rebuild it:
it keeps every committed input exactly as it is and appends the text that follows it in the same KEP, read with the
kep2026/neutral rules (scripts-2026/kepinput.py: Summary, Motivation, Proposal, Design Details; HTML comments stripped;
risk/security/alternatives/graduation/test/PRR/upgrade/skew/drawbacks subsections dropped), cut at a paragraph boundary.

Only the KEPs whose notes say the cap truncated them are extended. The appended text was leak-checked before any run:
a 5-gram check against the answer key and a blind reviewer that read only the appended text and the answer key;
every passage it flagged is in REMOVALS_LONG, and an input ends at END_LONG (the last passage the reviewer read).

usage: python3 -I extend_positive.py <positive_12k.json> <enhancements clone at 7f857a9c> <out.json>
(positive_12k.json: `git show 7992db8:evals/fixtures/real/positive.json`, the set as collected)"""
import json, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, '..', 'scripts-2026')]
from kepinput import build, ws_re
from positive_config import EXTEND, REMOVALS_LONG, END_LONG

CAP = 30000
src, repo, out = sys.argv[1:4]
cases = json.load(open(src, encoding='utf-8'))

def ngrams(s, n=5):
    w = re.findall(r"[a-z0-9`'._/-]+", s.lower())
    return {' '.join(w[i:i+n]) for i in range(len(w)-n+1)}

errors = []
for c in cases:
    if c['id'] not in EXTEND: continue
    path = re.search(r'/keps/(.*)/README.md', c['source_url']).group(1)
    full, _, _, _ = build(open(os.path.join(repo, 'keps', path, 'README.md'), encoding='utf-8').read(), cap=10**7)
    tail = c['input'][-150:]
    k = full.find(tail)
    if k < 0: errors.append((c['id'], 'committed input end not found in the KEP')); continue
    rest = full[k + len(tail):].strip()
    for r in REMOVALS_LONG.get(c['id'], []):
        rx = ws_re(r)
        if not rx.search(rest): errors.append((c['id'], 'removal not found', r[:60])); continue
        rest = rx.sub('', rest, count=1)
    rest = re.sub(r'\n{3,}', '\n\n', rest).strip()
    room = CAP - len(c['input']) - 2
    paras, keep, total = rest.split('\n\n'), [], 0
    for p in paras:
        if total + len(p) + 2 > room: break
        keep.append(p); total += len(p) + 2
    added = '\n\n'.join(keep)
    if c['id'] in END_LONG:
        e = added.rfind(END_LONG[c['id']])
        if e < 0: errors.append((c['id'], 'reviewed end not found')); continue
        added = added[:e + len(END_LONG[c['id']])]
    leaks = [(x['title'], sorted(ngrams(x['quote']) & ngrams(added))[:4]) for x in c['expected'] if ngrams(x['quote']) & ngrams(added)]
    n = len(REMOVALS_LONG.get(c['id'], []))
    c['input'] = c['input'] + '\n\n' + added
    c['notes'] = (c['notes'] + ' ' if c['notes'] else '') + (
        'Extended on 2026-12-14 to %d chars (production reads 30,000) with the text that follows in the KEP (kep2026 section rules)' % len(c['input'])
        + ('; %d passage(s) of the added text removed by its leak review.' % n if n else '; its leak review removed nothing.'))
    print(c['id'], len(c['input']), 'added', len(added), 'leaks', leaks)
if errors:
    for e in errors: print('ERROR', e)
    sys.exit(1)
json.dump(cases, open(out, 'w', encoding='utf-8'), indent=2, ensure_ascii=False)
