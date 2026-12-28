#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""פותח את index.html הנעול ומשחזר ממנו את קובץ המקור.
שימוש: SITE_PW=... python3 unlock.py ../index.html work/review-notebook.html"""
import base64, io, json, os, re, sys
from hashlib import pbkdf2_hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

src, dst = sys.argv[1], sys.argv[2]
page = io.open(src, encoding='utf-8').read()
v = json.loads(re.search(r'<script id="v" type="application/json">(.*?)</script>', page, re.S).group(1))
d = base64.b64decode
pw = os.environ['SITE_PW'].encode('utf-8')
for w in v['k']:
    try:
        kek = pbkdf2_hmac('sha256', pw, d(w['s']), v['it'], 32)
        ck = AESGCM(kek).decrypt(d(w['iv']), d(w['ct']), None)
        break
    except Exception:
        pass
else:
    sys.exit('wrong password')
html = AESGCM(ck).decrypt(d(v['iv']), d(v['ct']), None).decode('utf-8')
# הפעולה ההפוכה ל-build-site.py
html = html[html.index('</script>\n') + len('</script>\n'):]
html = html.replace('</style>\n</head>\n<body>\n', '</style>\n', 1)
tail = '\n\n</body>\n</html>\n'
assert html.endswith(tail)
os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
io.open(dst, 'w', encoding='utf-8').write(html[:-len(tail)] + '\n')
print('source restored', dst)
