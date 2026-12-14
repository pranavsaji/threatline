"""Build kep2026.json and neutral-designs.json from a shallow clone of kubernetes/enhancements.
usage: python3 -I build_sets.py <enhancements_clone> <commit> <outdir> [cap]
cap: most characters of input per design (default 12000, the cap the sets were built with; 30000 is what production
reads of one page). Past 12000 characters kep2026 also applies REMOVALS_LONG (passages the added text's leak review
removed) and ends at END_LONG (the last passage that review read), so the 12000 build is unchanged byte for byte."""
import json, re, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kepinput import build, strip_comments, CAP
from kep2026_config import KEPS, REMOVALS_LONG, END_LONG
from neutral_config import NEUTRAL

repo, commit, outdir = sys.argv[1:4]
cap = int(sys.argv[4]) if len(sys.argv) > 4 else CAP
norm = lambda s: re.sub(r'\s+', ' ', s).strip()

def read(path):
    return open(os.path.join(repo, 'keps', path, 'README.md'), encoding='utf-8').read()

def created(path):
    y = open(os.path.join(repo, 'keps', path, 'kep.yaml'), encoding='utf-8').read()
    return re.search(r'^creation-date:\s*"?([0-9-]+)"?', y, re.M).group(1)

def risks_section(text):
    lines = strip_comments(text).split('\n'); out = []; on = False; lv = None
    for l in lines:
        m = re.match(r'^(#{1,6})\s+(.*)', l)
        if m and on and len(m.group(1)) <= lv: break
        if m and re.match(r'risks and mitigations', m.group(2).strip(), re.I):
            on = True; lv = len(m.group(1))
        if on: out.append(l)
    return '\n'.join(out)

def ngrams(s, n=5):
    w = re.findall(r"[a-z0-9`'._/-]+", s.lower())
    return {' '.join(w[i:i+n]) for i in range(len(w)-n+1)}

def cut_note(cut, dropped):
    parts = []
    if dropped: parts.append('Dropped subsections by heading rule: ' + '; '.join(dropped) + '.')
    if cut: parts.append('Input capped at %d chars, cut at %s.' % (cap, cut))
    else: parts.append('Whole Summary/Motivation/Proposal/Design Details fit under the cap.')
    return ' '.join(parts)

def kep_num(path): return path.split('/')[1].split('-')[0]

errors = []
pos = []
for i, k in enumerate(KEPS, 1):
    t = read(k['path'])
    if cap > CAP: k = {**k, 'removals': list(k['removals']) + REMOVALS_LONG.get(k['path'], [])}
    inp, dropped, missing, cut = build(t, k['removals'], cap=cap, extra_drop=k.get('drop_headings', ()))
    if missing: errors.append((k['path'], 'removal not found', missing))
    if cap > CAP and k['path'] in END_LONG:
        e = inp.rfind(END_LONG[k['path']])
        if e < 0: errors.append((k['path'], 'reviewed end not found', END_LONG[k['path']][:60]))
        else: inp, cut = inp[:e + len(END_LONG[k['path']])], 'the last passage the leak reviewer read'
    rs = norm(risks_section(t))
    for e in k['expected']:
        if norm(e['quote']) not in rs: errors.append((k['path'], 'quote not in Risks section', e['quote'][:80]))
    # leak check: 5-gram overlap between each quote and the input
    leaks = []
    ig = ngrams(inp)
    for e in k['expected']:
        ov = ngrams(e['quote']) & ig
        if ov: leaks.append((e['title'], sorted(ov)[:5]))
    notes = []
    if k['removals']:
        notes.append('%d sentence(s)/passage(s) removed from kept sections because they stated a ground-truth risk or its mitigation.' % len(k['removals']))
    if k.get('drop_headings'):
        notes.append('Also dropped subsection(s): ' + '; '.join(k['drop_headings']) + '.')
    if k['notes_extra']: notes.append(k['notes_extra'])
    notes.append(cut_note(cut, dropped))
    if k['excluded_risks']: notes.append('Risks in the section not used as ground truth (not security): ' + k['excluded_risks'])
    n = kep_num(k['path'])
    pos.append({
        'id': 'kep2026-%03d' % i,
        'source_url': 'https://github.com/kubernetes/enhancements/blob/%s/keps/%s/README.md' % (commit, k['path']),
        'license': 'Apache-2.0',
        'domain': k['domain'],
        'summary': k['summary'],
        'input': inp,
        'expected': k['expected'],
        'notes': ' '.join(notes),
        'kep': 'KEP-' + n,
        'kep_url': 'https://github.com/kubernetes/enhancements/tree/master/keps/%s' % k['path'],
        'kep_issue': 'https://github.com/kubernetes/enhancements/issues/%s' % n,
        'creation_date': created(k['path']),
        'length': len(inp),
    })
    print('POS', n, len(inp), 'cut=', cut, 'leaks=', leaks)

neu = []
for i, (path, domain, summary, why, tricky) in enumerate(NEUTRAL, 1):
    t = read(path)
    inp, dropped, missing, cut = build(t, cap=cap)
    n = kep_num(path)
    neu.append({
        'id': 'neutral-%03d' % i,
        'source_url': 'https://github.com/kubernetes/enhancements/blob/%s/keps/%s/README.md' % (commit, path),
        'license': 'Apache-2.0',
        'domain': domain,
        'summary': summary,
        'input': inp,
        'why_benign': why,
        'tricky': tricky,
        'length': len(inp),
        'kep': 'KEP-' + n,
        'creation_date': created(path),
        'notes': cut_note(cut, dropped) + ' Risks and Mitigations section (performance/compatibility only) left out of the input, as for the positive KEPs.',
    })
    print('NEU', n, len(inp), tricky)

if errors:
    for e in errors: print('ERROR', e)
    sys.exit(1)
json.dump(pos, open(os.path.join(outdir, 'kep2026.json'), 'w'), indent=2, ensure_ascii=False)
json.dump(neu, open(os.path.join(outdir, 'neutral-designs.json'), 'w'), indent=2, ensure_ascii=False)
print('wrote', len(pos), sum(len(p['expected']) for p in pos), len(neu))
