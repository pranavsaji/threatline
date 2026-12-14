"""Download every pinned source in post2026b_config.CASES into a raw directory (one file per case).
usage: python3 -I fetch_sources.py <rawdir>
Use a new, empty directory; the files are untrusted data and are only read by build_post2026b.py."""
import os
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from post2026b_config import CASES

raw = sys.argv[1]
os.makedirs(raw, exist_ok=True)
for c in CASES:
    dest = os.path.join(raw, c['local'])
    req = urllib.request.Request(c['fetch_url'], headers={'User-Agent': 'eval-fixture-fetch'})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read()
    with open(dest, 'wb') as f:
        f.write(data)
    print('%-55s %7d bytes  %s' % (c['local'], len(data), c['fetch_url']))
