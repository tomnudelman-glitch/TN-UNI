# -*- coding: utf-8 -*-
"""בונה את site/index.html העומד בפני עצמו מתוך קובץ מקור הארטיפקט."""
import os
import json
import time
SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'review-notebook.html')
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'site', 'index.html')
PRE = '''<!doctype html>
<html lang="he" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<style>:root{color-scheme:light}body{margin:0}[hidden]{display:none!important}</style>
<script>
window.__BUILD__ = "__BUILD_ID__";
/* נקבע לפני הציור הראשון, כדי שלא תהיה הבזקה של המצב הלא נכון */
(function(){
  try{
    var t = localStorage.getItem('hm:theme');
    if (!t) {
      var w = Math.min(window.innerWidth || 9999, (screen && screen.width) || 9999);
      t = w <= 860 ? 'dark' : '';
    }
    if (t === 'dark' || t === 'light') document.documentElement.setAttribute('data-theme', t);
  }catch(e){}
})();
</script>
'''
h = open(SRC, encoding='utf-8').read()
assert h.count('</style>\n') >= 1
# סוגרים את ה-head אחרי גוש הסגנונות האחרון שלפני תחילת הגוף
i = h.index('</style>\n\n<svg width="0"')
h = h[:i] + '</style>\n</head>\n<body>\n' + h[i + len('</style>\n'):]
out = PRE + h.rstrip('\n') + '\n\n</body>\n</html>\n'
os.makedirs(os.path.dirname(OUT), exist_ok=True)
BUILD = time.strftime('%Y%m%d-%H%M%S')
out = out.replace('__BUILD_ID__', BUILD)
open(OUT, 'w', encoding='utf-8').write(out)
with open(os.path.join(os.path.dirname(OUT), 'version.json'), 'w', encoding='utf-8') as f:
    json.dump({'build': BUILD}, f)
print('built', OUT, '· build', BUILD)
