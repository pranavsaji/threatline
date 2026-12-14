"""Build an eval input from a non-KEP design document (Markdown explainer/proposal, IETF Internet-Draft
plain text, or PEP reStructuredText), following the same rules as kepinput.py:

- the document is turned into Markdown-style headed sections without changing its words
  (IETF: page headers/footers removed, numbered headings marked with '#', body dedented;
  PEP: underlined headings marked with '#');
- every section is kept in document order EXCEPT subtrees whose heading matches DROP (the KEP builder's
  risk/security/alternatives/graduation/test/PRR/upgrade/version-skew/drawbacks rule, widened with the
  equivalent sections of these formats: privacy, IANA, references, acknowledgements, change logs, the
  'About This Document' note of kramdown drafts,
  backwards compatibility, rejected ideas, open issues, boilerplate front matter) or a configured
  extra heading;
- HTML comments stripped;
- configured removals (verbatim passages that state a ground-truth risk or its mitigation) are cut;
- the result is capped at CAP chars at a section or paragraph boundary (same algorithm as kepinput.build).
"""
import re
from kepinput import CAP, ws_re, strip_comments

DROP = re.compile(
    r'risk|secur(?!ity profile)|alternative|graduation|test plan|production readiness|\bprr\b|upgrade|version skew|drawback'
    r'|privacy|\biana\b|references|acknowledg|implementation status|change ?log|change history|changes? (since|from|to)|document history'
    r'|revision history|contributors|authors?\'? address|table of contents|status of this memo|copyright|abuse'
    r'|backwards? compat|how to teach|reference implementation|rejected|open (issues|questions)|footnotes'
    r'|requirements language|conventions and definitions|requirements notation|threat model|considered'
    r'|stakeholder|self-review|questionnaire|faq|about this document',
    re.I)


def ietf_to_md(t):
    """Plain-text Internet-Draft -> Markdown headings. Words are unchanged; only layout is touched."""
    t = t.replace('\f', '\n')
    out = []
    started = False
    for l in t.split('\n'):
        if re.search(r'\[Page \d+\]\s*$', l):
            continue
        if re.match(r'^(Internet-Draft|RFC \d+)\s{2,}.*\s{2,}\S.*\d{4}\s*$', l):
            continue
        if not started:
            if re.match(r'^Abstract\s*$', l):
                started = True
                out.append('## Abstract')
            continue
        m = re.match(r'^(\d+(?:\.\d+)*)\.\s+(\S.*)$', l) or re.match(r'^(Appendix [A-Z](?:\.\d+)*)\.\s+(\S.*)$', l)
        if m:
            depth = m.group(1).replace('Appendix ', '').count('.') + 2
            out.append('#' * min(depth, 6) + ' ' + m.group(1) + '. ' + m.group(2).strip())
            continue
        if re.match(r'^(About This Document|Status of This Memo|Copyright Notice|Table of Contents|Acknowledge?ments|Authors?\' Addresses|'
                    r'Contributors|Index|Normative References|Informative References|References)\s*$', l):
            out.append('## ' + l.strip())
            continue
        out.append(l[3:] if l.startswith('   ') else l.lstrip())
    md = '\n'.join(out)
    md = re.sub(r'[ \t]+\n', '\n', md)
    return re.sub(r'\n{3,}', '\n\n', md)


def rst_to_md(t):
    """PEP reStructuredText -> Markdown headings (underlined titles only); skips the RFC 822 preamble."""
    lines = t.split('\n')
    out = []
    order = []
    i = 0
    # skip the PEP header block (up to the first blank line)
    while i < len(lines) and lines[i].strip():
        i += 1
    while i < len(lines):
        l = lines[i]
        nxt = lines[i + 1] if i + 1 < len(lines) else ''
        if l.strip() and re.match(r'^([=\-~^"\'`#*+])\1{2,}\s*$', nxt) and len(nxt.strip()) >= len(l.strip()):
            ch = nxt.strip()[0]
            if ch not in order:
                order.append(ch)
            out.append('#' * min(order.index(ch) + 2, 6) + ' ' + l.strip())
            i += 2
            continue
        out.append(l)
        i += 1
    return re.sub(r'\n{3,}', '\n\n', '\n'.join(out))


def headings(lines):
    heads = []
    infence = False
    for i, l in enumerate(lines):
        if l.strip().startswith('```'):
            infence = not infence
            continue
        if infence:
            continue
        m = re.match(r'^(#{1,6})\s+(.*?)\s*#*\s*$', l)
        if m:
            heads.append((len(m.group(1)), m.group(2).strip(), i))
    return heads


def chunks_of(md, extra_drop=(), start_at=None):
    """(title, level, body) for every kept heading, in order; dropped subtrees skipped. Text before the first
    heading (e.g. a title line) is kept as its own chunk unless start_at names the first heading to keep."""
    lines = strip_comments(md).split('\n')
    heads = headings(lines)
    out = []
    dropped = []
    started = start_at is None
    if heads and started:
        pre = '\n'.join(lines[:heads[0][2]]).strip()
        if pre:
            out.append(('(preamble)', 0, pre))
    drop_level = None
    for j, (lv, ti, i) in enumerate(heads):
        nxt = heads[j + 1][2] if j + 1 < len(heads) else len(lines)
        if not started:
            if re.search(start_at, ti, re.I):
                started = True
            else:
                continue
        if drop_level is not None and lv > drop_level:
            continue
        drop_level = None
        if DROP.search(ti) or ti in extra_drop:
            drop_level = lv
            dropped.append(ti)
            continue
        out.append((ti, lv, '\n'.join(lines[i:nxt]).strip()))
    return out, dropped


def assemble(chunks, removals=(), cap=CAP):
    """Same removal and cap logic as kepinput.build."""
    applied = []
    new = []
    for ti, lv, body in chunks:
        for r in removals:
            pat = ws_re(r).pattern
            whole_line = re.compile(r'(?m)^[ \t]*' + pat + r'[ \t]*(\n|$)')
            rx = ws_re(r)
            if whole_line.search(body):
                body = whole_line.sub('', body, count=1)
                applied.append(r)
            elif rx.search(body):
                body = rx.sub('', body, count=1)
                applied.append(r)
        body = re.sub(r'\n{3,}', '\n\n', body).strip()
        new.append((ti, lv, body))
    missing = [r for r in removals if r not in applied]
    parts = []
    total = 0
    cut = None
    for ti, lv, body in new:
        if not body or re.fullmatch(r'#{1,6} [^\n]*', body):
            continue
        add = len(body) + (2 if parts else 0)
        if total + add <= cap:
            parts.append(body)
            total += add
            continue
        paras = body.split('\n\n')
        keep = []
        for p in paras:
            a = len(p) + 2
            if total + a > cap:
                break
            keep.append(p)
            total += a
        if len(keep) > 1:
            parts.append('\n\n'.join(keep))
            cut = 'paragraph boundary inside "%s"' % ti
        else:
            cut = 'section boundary before "%s"' % ti
        break
    return '\n\n'.join(parts), missing, cut


def build_doc(text, fmt, removals=(), extra_drop=(), start_at=None, cap=CAP):
    md = {'md': lambda s: s, 'ietf': ietf_to_md, 'rst': rst_to_md}[fmt](text)
    chunks, dropped = chunks_of(md, extra_drop, start_at)
    inp, missing, cut = assemble(chunks, removals, cap)
    return inp, dropped, missing, cut


def section_text(text, fmt, pattern):
    """Text of every section (with its subsections) whose heading matches pattern: where quotes must come from."""
    md = {'md': lambda s: s, 'ietf': ietf_to_md, 'rst': rst_to_md}[fmt](text)
    lines = strip_comments(md).split('\n')
    out = []
    on = False
    lv = None
    infence = False
    for l in lines:
        if l.strip().startswith('```'):
            infence = not infence
        m = None if infence else re.match(r'^(#{1,6})\s+(.*)', l)
        if m and on and len(m.group(1)) <= lv:
            on = False
        if m and not on and re.search(pattern, m.group(2).strip(), re.I):
            on = True
            lv = len(m.group(1))
        if on:
            out.append(l)
    return '\n'.join(out)
