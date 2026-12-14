"""Build neutral2.json, a negative-control set (no answer key: nothing should be found).
usage: python3 -I build_neutral2.py [k8s_clone] [peps_clone] [outdir] [used_sources_json]

Defaults: <here>/k8s (kubernetes/enhancements), <here>/peps (python/peps), <here>, <here>/../used-sources.json.
The clones must be at the pinned commits in neutral2_config.py; they are untrusted data and only read.

Inputs: KEPs with kepinput.build(text, cap=30000) (Summary, Motivation, Proposal, Design Details; Risks and
Mitigations and the other risk/test/graduation subsections dropped); PEPs with docinput.build_doc(text, 'rst',
cap=30000, start_at=Abstract) (every section from Abstract on, except the DROP rule's: Security Implications, Backwards Compatibility, Rejected Ideas,
How to Teach This, Reference Implementation, Open Issues, ...).

Checks (the build fails on any): clone commits match the pins; every input >= 3,000 chars; ids unique;
creation_date >= 2026-01-01; no source path, URL, KEP number or PEP number in used-sources.json.
"""
import glob
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from kepinput import build as kep_build
from docinput import build_doc
from neutral2_config import KEPS, PEPS, K8S_COMMIT, PEPS_COMMIT

CAP = 30000
args = sys.argv[1:]
k8s = args[0] if len(args) > 0 else os.path.join(HERE, 'k8s')
peps = args[1] if len(args) > 1 else os.path.join(HERE, 'peps')
outdir = args[2] if len(args) > 2 else HERE
used_path = args[3] if len(args) > 3 else os.path.join(HERE, '..', 'used-sources.json')

errors = []


def head(repo):
    return subprocess.run(['git', '-C', repo, 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()


if head(k8s) != K8S_COMMIT:
    errors.append(('*', 'kubernetes/enhancements clone not at pinned commit', head(k8s)))
if head(peps) != PEPS_COMMIT:
    errors.append(('*', 'python/peps clone not at pinned commit', head(peps)))

used = json.load(open(used_path))
used_txt = '\n'.join(used)
used_keps = set(re.findall(r'keps/sig-[^/]+/(\d+)-', used_txt))
used_peps = set(int(n) for n in re.findall(r'pep-(\d{4})', used_txt))


def cut_note(cut, dropped, kind):
    parts = []
    if dropped:
        parts.append('Dropped sections by heading rule: ' + '; '.join(dropped) + '.')
    if cut:
        parts.append('Input capped at %d chars, cut at %s.' % (CAP, cut))
    elif kind == 'kep':
        parts.append('Whole Summary/Motivation/Proposal/Design Details fit under the cap.')
    else:
        parts.append('All kept sections fit under the cap.')
    if kind == 'kep':
        parts.append('Risks and Mitigations section left out of the input, as for the positive KEPs.')
    else:
        parts.append('Input starts at Abstract (header and Sphinx directives before it left out). Security Implications section left out of the input (it states no new security implications).')
    return ' '.join(parts)


def creation_date(kind, text):
    if kind == 'kep':
        return re.search(r'creation-date:\s*"?(\d{4}-\d{2}-\d{2})', text).group(1)
    import datetime
    s = re.search(r'^Created:\s*(.+)$', text, re.M).group(1).strip()
    return str(datetime.datetime.strptime(s, '%d-%b-%Y').date())


out = []
rows = []
for path, domain, summary, why, tricky, evidence in KEPS:
    num = path.split('/')[1].split('-')[0]
    readme = os.path.join(k8s, 'keps', path, 'README.md')
    text = open(readme, encoding='utf-8').read()
    kep_yaml = open(os.path.join(k8s, 'keps', path, 'kep.yaml'), encoding='utf-8').read()
    inp, dropped, missing, cut = kep_build(text, cap=CAP)
    url = 'https://github.com/kubernetes/enhancements/blob/%s/keps/%s/README.md' % (K8S_COMMIT, path)
    if num in used_keps or ('keps/' + path) in used_txt:
        errors.append((path, 'KEP already used', num))
    rows.append(dict(source_url=url, license='Apache-2.0', domain=domain, summary=summary, input=inp,
                     why_benign=why, tricky=tricky, kep='KEP-' + num, source_kind='kep',
                     creation_date=creation_date('kep', kep_yaml),
                     notes=cut_note(cut, dropped, 'kep') + ' Creation: ' + evidence, _cut=cut))

for num, domain, summary, why, tricky, evidence in PEPS:
    rel = 'peps/pep-%04d.rst' % num
    text = open(os.path.join(peps, rel), encoding='utf-8').read()
    inp, dropped, missing, cut = build_doc(text, 'rst', start_at=r'^Abstract$', cap=CAP)
    url = 'https://github.com/python/peps/blob/%s/%s' % (PEPS_COMMIT, rel)
    if num in used_peps:
        errors.append((rel, 'PEP already used', num))
    rows.append(dict(source_url=url, license='Public domain or CC0-1.0-Universal (PEP copyright notice)',
                     domain=domain, summary=summary, input=inp, why_benign=why, tricky=tricky,
                     pep='PEP %d' % num, source_kind='rst', creation_date=creation_date('pep', text),
                     notes=cut_note(cut, dropped, 'pep') + ' Creation: ' + evidence, _cut=cut))

for i, r in enumerate(rows, 1):
    cid = 'neutral2-%03d' % i
    r.pop('_cut')
    case = {'id': cid}
    for k in ('source_url', 'license', 'domain', 'summary', 'input', 'why_benign', 'tricky'):
        case[k] = r[k]
    case['length'] = len(r['input'])
    for k in ('kep', 'pep', 'source_kind', 'creation_date', 'notes'):
        if k in r:
            case[k] = r[k]
    if case['source_url'] in used:
        errors.append((cid, 'source_url in used-sources.json', case['source_url']))
    if case['length'] < 3000:
        errors.append((cid, 'input under 3,000 chars', case['length']))
    if case['creation_date'] < '2026-01-01':
        errors.append((cid, 'created before 2026-01-01', case['creation_date']))
    if case['domain'] not in ('platform', 'api', 'web', 'data', 'ai'):
        errors.append((cid, 'bad domain', case['domain']))
    out.append(case)
    print('%s %-8s %-5s len=%5d tricky=%-5s created=%s' % (cid, case.get('kep') or case.get('pep'), case['domain'],
                                                           case['length'], case['tricky'], case['creation_date']))

if len({c['id'] for c in out}) != len(out):
    errors.append(('*', 'repeated id', ''))
if len({c['source_url'] for c in out}) != len(out):
    errors.append(('*', 'repeated source', ''))
if errors:
    for e in errors:
        print('ERROR', e)
    sys.exit(1)
json.dump(out, open(os.path.join(outdir, 'neutral2.json'), 'w'), indent=1, ensure_ascii=False)
long_ = sum(1 for c in out if c['length'] > 12000)
print('wrote %d cases (%d KEPs, %d PEPs); %d over 12,000 chars; total %d chars; %d tricky'
      % (len(out), len(KEPS), len(PEPS), long_, sum(c['length'] for c in out), sum(c['tricky'] for c in out)))
