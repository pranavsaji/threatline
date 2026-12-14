"""Build a KEP eval input: Summary, Motivation, Proposal, Design Details (in that order),
HTML comments stripped, risk/security/alternatives/graduation/test/PRR/upgrade/skew/drawbacks
subsections dropped, capped at CAP chars at a section or paragraph boundary."""
import re
CAP = 12000
TOP = [r'^summary$', r'^motivation$', r'^proposal$', r'^design details$']
DROP = re.compile(r'risk|secur(?!ity profile)|alternative|graduation|test plan|production readiness|\bprr\b|upgrade|version skew|drawback', re.I)

def strip_comments(t):
    return re.sub(r'<!--.*?-->', '', t, flags=re.S)

def headings(lines):
    heads = []; infence = False
    for i, l in enumerate(lines):
        if l.strip().startswith('```'):
            infence = not infence; continue
        if infence: continue
        m = re.match(r'^(#{1,6})\s+(.*?)\s*#*\s*$', l)
        if m: heads.append((len(m.group(1)), m.group(2).strip(), i))
    return heads

def blocks(text, extra_drop=()):
    """Return list of (title, text) top-level chunks, each chunk = a kept heading and its body
    up to next heading (sub-headings become their own chunks so they can be dropped)."""
    lines = strip_comments(text).split('\n')
    heads = headings(lines)
    out = []; dropped = []
    for top in TOP:
        idx = [k for k, (lv, ti, i) in enumerate(heads) if lv == 2 and re.search(top, ti, re.I)]
        if not idx: continue
        k = idx[0]; lv0 = heads[k][0]
        end_k = next((j for j in range(k + 1, len(heads)) if heads[j][0] <= lv0), len(heads))
        drop_level = None
        for j in range(k, end_k):
            lv, ti, i = heads[j]
            nxt = heads[j + 1][2] if j + 1 < len(heads) else len(lines)
            if drop_level is not None and lv > drop_level: continue
            drop_level = None
            if j > k and (DROP.search(ti) or ti in extra_drop):
                drop_level = lv; dropped.append(ti); continue
            body = '\n'.join(lines[i:nxt]).strip()
            out.append((ti, lv, body))
    return out, dropped

def ws_re(r):
    return re.compile(r'\s+'.join(re.escape(w) for w in r.split()))

def build(text, removals=(), cap=CAP, extra_drop=()):
    chunks, dropped = blocks(text, extra_drop)
    joined_full = None
    # apply removals on chunk bodies
    applied = []
    new = []
    for ti, lv, body in chunks:
        for r in removals:
            pat = ws_re(r).pattern
            whole_line = re.compile(r'(?m)^[ \t]*' + pat + r'[ \t]*(\n|$)')
            rx = ws_re(r)
            if whole_line.search(body):
                body = whole_line.sub('', body, count=1); applied.append(r)
            elif rx.search(body):
                body = rx.sub('', body, count=1); applied.append(r)
        body = re.sub(r'\n{3,}', '\n\n', body).strip()
        new.append((ti, lv, body))
    missing = [r for r in removals if r not in applied]
    # drop chunks that are only a heading after removal
    parts = []; total = 0; cut = None
    for ti, lv, body in new:
        if not body: continue
        add = len(body) + (2 if parts else 0)
        if total + add <= cap:
            parts.append(body); total += add; continue
        # paragraph-level cut inside first section that does not fit
        paras = body.split('\n\n'); keep = []
        for p in paras:
            a = len(p) + 2
            if total + a > cap: break
            keep.append(p); total += a
        if len(keep) > 1:  # more than the heading alone
            parts.append('\n\n'.join(keep)); cut = 'paragraph boundary inside "%s"' % ti
        else:
            cut = 'section boundary before "%s"' % ti
        break
    return '\n\n'.join(parts), dropped, missing, cut

if __name__ == '__main__':
    import sys
    t = open(sys.argv[1]).read()
    inp, dropped, missing, cut = build(t)
    print(inp)
    print('\n#### DROPPED:', dropped, '\n#### CUT:', cut, '\n#### LEN:', len(inp), file=sys.stderr)
