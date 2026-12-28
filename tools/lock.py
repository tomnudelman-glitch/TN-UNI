#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
נועל קובץ HTML שלם מאחורי סיסמה, בהצפנה אמיתית.

הרעיון: המסמך כולו מוצפן ב-AES-GCM במפתח תוכן אקראי. המפתח עצמו נשמר
עטוף פעם אחת לכל סיסמה, כשכל עטיפה נגזרת מהסיסמה ב-PBKDF2. מי שאין לו
סיסמה רואה בקוד המקור בלוק מוצפן בלבד — לא את הסיכומים, לא את שמות
הקורסים, ואפילו לא את העיצוב. זו לא בדיקה בג׳אווהסקריפט שאפשר לעקוף,
כי הטקסט פשוט לא נמצא שם.

שימוש:  python3 lock.py site/index.html site-locked/index.html "סיסמה" ["סיסמה שנייה" ...]
"""
import base64, io, json, os, sys
from hashlib import pbkdf2_hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ITER = 310000


def b64(b):
    return base64.b64encode(b).decode('ascii')


GATE = u"""<!doctype html>
<html lang="he" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<title>__TITLE__</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Bellefair&family=Heebo:wght@400;500;600&display=swap">
<style>
  :root{
    --bg:#f0e9db; --ink:#1e1b14; --muted:#6f6756; --rule:#cbc1a9; --accent:#8c2f20;
    color-scheme:light;
  }
  @media (prefers-color-scheme:dark){
    :root{ --bg:#14130e; --ink:#ebe3d1; --muted:#978f7c; --rule:#3c382d; --accent:#d8826a;
      color-scheme:dark; }
  }
  *{box-sizing:border-box}
  body{
    margin:0; min-height:100dvh; background:var(--bg); color:var(--ink);
    font-family:"Heebo",system-ui,sans-serif; display:flex; align-items:center;
    justify-content:center;
    padding:40px max(20px,env(safe-area-inset-right,0px)) 40px max(20px,env(safe-area-inset-left,0px));
  }
  /* גרגר נייר, כמו בשאר האתר */
  body::after{
    content:""; position:fixed; inset:0; pointer-events:none; opacity:.05;
    mix-blend-mode:multiply; background-size:180px 180px;
    background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='180' height='180'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.82' numOctaves='3'/%3E%3C/filter%3E%3Crect width='180' height='180' filter='url(%23n)'/%3E%3C/svg%3E");
  }
  main{width:100%; max-width:390px; position:relative; z-index:1}
  .mark{width:15px;height:15px;color:var(--accent);display:block;margin-bottom:20px}
  h1{
    font-family:"Bellefair",Georgia,serif; font-weight:400; margin:0;
    font-size:clamp(40px,13vw,58px); line-height:1; letter-spacing:-.01em;
  }
  .sub{
    margin:14px 0 0; color:var(--muted); font-size:12px; letter-spacing:.11em; line-height:1.7;
  }
  hr{border:0; border-top:2px solid var(--ink); margin:22px 0 0}
  form{margin:0; padding-top:22px}
  label{
    display:block; font-size:10.5px; letter-spacing:.16em; color:var(--muted);
    font-weight:600; margin-bottom:9px;
  }
  input[type=password]{
    width:100%; background:transparent; border:0; border-bottom:1px solid var(--rule);
    border-radius:0; padding:9px 2px; font-size:17px; color:var(--ink);
    font-family:inherit; letter-spacing:.04em;
  }
  input[type=password]:focus{outline:none; border-bottom-color:var(--accent)}
  .row{display:flex; align-items:center; justify-content:space-between; gap:16px; margin-top:22px}
  .remember{display:flex; align-items:center; gap:8px; font-size:11.5px; letter-spacing:.08em; color:var(--muted)}
  .remember input{accent-color:var(--accent); width:14px; height:14px}
  button{
    background:transparent; border:0; border-bottom:1px solid var(--ink); border-radius:0;
    padding:7px 0; color:var(--ink); font-family:inherit; font-size:12.5px;
    font-weight:600; letter-spacing:.11em; cursor:pointer;
  }
  button:hover:not(:disabled){color:var(--accent); border-bottom-color:var(--accent)}
  button:disabled{opacity:.45; cursor:default}
  .msg{margin:18px 0 0; min-height:17px; font-size:11.5px; letter-spacing:.07em; color:var(--accent)}
  .foot{margin:34px 0 0; padding-top:14px; border-top:1px solid var(--rule);
    font-size:10.5px; letter-spacing:.09em; color:var(--muted); line-height:1.8}
  @media (prefers-reduced-motion:no-preference){
    main{animation:rise .5s cubic-bezier(.2,.75,.25,1) both}
    @keyframes rise{from{opacity:0;transform:translateY(9px)}to{opacity:1;transform:none}}
  }
</style>
</head>
<body>
<main>
  <svg class="mark" viewBox="0 0 32 32" aria-hidden="true">
    <rect x="6" y="6" width="20" height="20" fill="currentColor"/>
    <rect x="6" y="6" width="20" height="20" fill="currentColor" opacity=".5" transform="rotate(45 16 16)"/>
  </svg>
  <h1>__TITLE__</h1>
  <p class="sub">הדף הזה מוצפן. הסיכומים נפתחים בעזרת הסיסמה, ובלעדיה הם אינם קיימים בקוד המקור.</p>
  <hr>
  <form id="f" autocomplete="on">
    <label for="p">סיסמה</label>
    <input id="p" type="password" autocomplete="current-password" autofocus>
    <div class="row">
      <span class="remember"><input id="r" type="checkbox" checked><label for="r" style="margin:0;letter-spacing:.08em;font-weight:400;font-size:11.5px">לזכור במכשיר הזה</label></span>
      <button id="b" type="submit">כניסה</button>
    </div>
    <p class="msg" id="m" role="status" aria-live="polite"></p>
  </form>
  <p class="foot">בר-אילן · מדעי המדינה ולימודי המזרח התיכון</p>
</main>
<script id="v" type="application/json">__VAULT__</script>
<script>
(function(){
  var V = JSON.parse(document.getElementById('v').textContent);
  var KEY = 'hm:k';
  var f=document.getElementById('f'), p=document.getElementById('p'),
      b=document.getElementById('b'), m=document.getElementById('m'), r=document.getElementById('r');

  function raw(s){ var x=atob(s), a=new Uint8Array(x.length);
    for(var i=0;i<x.length;i++) a[i]=x.charCodeAt(i); return a; }

  if(!(window.crypto && crypto.subtle)){
    m.textContent='הדפדפן הזה אינו תומך בפענוח. נסה דפדפן עדכני, או פתח את הדף דרך https.';
    b.disabled=true; return;
  }

  /* גוזר מפתח מהסיסמה, ומנסה לפתוח איתו כל אחת מהעטיפות שנשמרו */
  function unwrap(pw){
    var enc=new TextEncoder();
    return crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits'])
      .then(function(base){
        var tries = V.k.map(function(w){
          return crypto.subtle.deriveBits(
              {name:'PBKDF2', salt:raw(w.s), iterations:V.it, hash:'SHA-256'}, base, 256)
            .then(function(bits){
              return crypto.subtle.importKey('raw', bits, {name:'AES-GCM'}, false, ['decrypt']);
            })
            .then(function(kek){
              return crypto.subtle.decrypt({name:'AES-GCM', iv:raw(w.iv)}, kek, raw(w.ct));
            })
            .then(function(keyBytes){
              return crypto.subtle.importKey('raw', keyBytes, {name:'AES-GCM'}, false, ['decrypt']);
            });
        });
        return Promise.allSettled(tries).then(function(res){
          for(var i=0;i<res.length;i++) if(res[i].status==='fulfilled') return res[i].value;
          throw new Error('bad');
        });
      });
  }

  function open_(pw, quiet){
    b.disabled=true; if(!quiet) m.textContent='פותח…';
    return unwrap(pw)
      .then(function(k){
        return crypto.subtle.decrypt({name:'AES-GCM', iv:raw(V.iv)}, k, raw(V.ct));
      })
      .then(function(buf){
        var html=new TextDecoder().decode(buf);
        try{ r.checked ? localStorage.setItem(KEY,pw) : localStorage.removeItem(KEY); }catch(e){}
        document.open(); document.write(html); document.close();
      })
      .catch(function(){
        b.disabled=false;
        try{ localStorage.removeItem(KEY); }catch(e){}
        if(!quiet){ m.textContent='סיסמה שגויה.'; p.select(); }
        else { m.textContent=''; }
      });
  }

  f.addEventListener('submit', function(e){
    e.preventDefault();
    var pw=p.value; if(!pw) return;
    open_(pw,false);
  });

  /* כניסה חוזרת במכשיר שנשמר בו */
  var saved=null; try{ saved=localStorage.getItem(KEY); }catch(e){}
  if(saved){ m.textContent='פותח…'; open_(saved,true); }
})();
</script>
</body>
</html>
"""


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    src, dst = sys.argv[1], sys.argv[2]
    pws = sys.argv[3:]

    html = io.open(src, encoding='utf-8').read()

    # כותרת הדף נשמרת, כדי שהלשונית תיראה נכון גם לפני הפתיחה
    title = 'המסכם'
    a = html.find('<title>')
    if a != -1:
        title = html[a + 7:html.find('</title>', a)].strip() or title

    ck = os.urandom(32)
    iv = os.urandom(12)
    ct = AESGCM(ck).encrypt(iv, html.encode('utf-8'), None)

    wraps = []
    for pw in pws:
        salt = os.urandom(16)
        kek = pbkdf2_hmac('sha256', pw.encode('utf-8'), salt, ITER, 32)
        wiv = os.urandom(12)
        wct = AESGCM(kek).encrypt(wiv, ck, None)
        wraps.append({'s': b64(salt), 'iv': b64(wiv), 'ct': b64(wct)})

    vault = json.dumps({'it': ITER, 'iv': b64(iv), 'ct': b64(ct), 'k': wraps},
                       ensure_ascii=True, separators=(',', ':'))

    out = (GATE.replace('__VAULT__', vault)
               .replace('__TITLE__', title))

    d = os.path.dirname(dst)
    if d:
        try:
            os.makedirs(d)
        except OSError:
            pass
    io.open(dst, 'w', encoding='utf-8').write(out)
    print(u'נעול: %s  (%.2f MB מקור → %.2f MB מוצפן, %d סיסמאות)'
          % (dst, len(html.encode('utf-8')) / 1048576.0,
             len(out.encode('utf-8')) / 1048576.0, len(pws)))


main()
