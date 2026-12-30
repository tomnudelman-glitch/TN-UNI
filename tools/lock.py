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
<script>
/* אותו מצב תצוגה כמו באתר, לפני הציור הראשון */
(function(){
  var t=''; try{ t=localStorage.getItem('hm:theme')||''; }catch(e){}
  if(!t) t = Math.min(innerWidth||9999,(screen&&screen.width)||9999)<=860 || matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme',t);
})();
</script>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Rubik:wght@400;500;600;700;800&display=swap" media="print" onload="this.media='all'">
<style>
  :root{--bg:#e0deda;--stone:url("img/stone-light.webp");color-scheme:light}
  :root[data-theme="dark"]{--bg:#121417;--stone:url("img/stone-dark.webp");color-scheme:dark}
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;min-height:100dvh;background:var(--bg) var(--stone) 50% 0/1400px;font-family:"Rubik",system-ui,Arial,sans-serif;color:#fbf1dc;overflow-x:hidden}
  @media(max-width:860px){body{background-size:900px}}
  #film{position:fixed;inset:0;overflow:hidden;background:#1a110b 50% 50%/cover no-repeat;transition:opacity .5s ease}
  #film video{position:absolute;inset:0;width:100%;height:100%;object-fit:cover;opacity:0}
  #film video.on{opacity:1}
  .shade{position:absolute;inset:0;opacity:0;transition:opacity .9s ease;background:radial-gradient(60% 42% at 50% 40%,rgb(14 8 4/.72),rgb(14 8 4/.3) 62%,rgb(14 8 4/.12))}
  .named .shade{opacity:1}
  .ask .shade{background:linear-gradient(rgb(14 8 4/.5),rgb(14 8 4/.62));}
  main{position:relative;z-index:2;min-height:100vh;min-height:100dvh;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:26px;
    padding:24px max(20px,env(safe-area-inset-right,0px)) 24px max(20px,env(safe-area-inset-left,0px));transition:opacity .4s ease}
  .title{display:grid;justify-items:center;margin:0;transform:translateY(-9.5vh);transition:transform .8s cubic-bezier(.2,.8,.2,1)}
  .ask .title{transform:none}
  .mark{width:clamp(44px,5vw,68px);height:clamp(44px,5vw,68px);color:#f0cf8a;margin-bottom:clamp(18px,3vw,40px);opacity:0;transform:translateY(14vh) rotate(-120deg) scale(.4)}
  h1{margin:0;font-size:clamp(76px,13vw,184px);font-weight:700;line-height:1;letter-spacing:-.035em;display:flex;filter:drop-shadow(0 6px 22px rgb(0 0 0/.55))}
  .ask h1{font-size:clamp(68px,9vw,128px)}
  h1 span{display:block;opacity:0;transform:translateY(20vh) rotate(var(--r))}
  .named .mark,.named h1 span{opacity:1;transform:none;transition:transform 1.05s cubic-bezier(.16,.84,.3,1) var(--d,.16s),opacity .7s ease var(--d,.16s)}
  form{display:none;width:100%;max-width:400px;margin:0;opacity:0;transform:translateY(18px)}
  .ask form{display:block}
  .ask.in form{opacity:1;transform:none;transition:opacity .6s ease .1s,transform .7s cubic-bezier(.2,.8,.2,1) .1s}
  .field{display:flex;gap:6px;padding:6px;border-radius:999px;background:rgb(24 15 9/.62);box-shadow:inset 0 0 0 1px rgb(255 240 210/.34),0 10px 30px rgb(0 0 0/.35)}
  .field:focus-within{box-shadow:inset 0 0 0 2px #f0cf8a,0 10px 30px rgb(0 0 0/.35)}
  input[type=password]{flex:1;min-width:0;height:48px;border:0;background:none;color:#fff;font:500 17px/1 inherit;font-family:inherit;padding:0 18px;outline:none}
  input[type=password]::placeholder{color:rgb(251 241 220/.78)}
  button{height:48px;border:0;border-radius:999px;padding:0 26px;background:#fbf1dc;color:#21150c;font:600 16px/1 "Rubik",system-ui,Arial,sans-serif;cursor:pointer}
  button:hover:not(:disabled){background:#fff}
  button:disabled{opacity:.6;cursor:default}
  button:focus-visible,.remember input:focus-visible{outline:3px solid #f0cf8a;outline-offset:2px}
  .remember{display:flex;align-items:center;justify-content:center;gap:9px;min-height:44px;margin-top:8px;font-size:15px;color:#fbf1dc;cursor:pointer}
  .remember input{width:18px;height:18px;accent-color:#f0cf8a;margin:0}
  .msg{margin:0;min-height:24px;text-align:center;font-size:15.5px;font-weight:500;color:#ffd9a0}
  .vh{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
  .leave #film,.leave main{opacity:0}
  .bare #film,.bare main{display:none}
  @media (prefers-reduced-motion:reduce){*{transition:none!important}}
</style>
</head>
<body>
<div id="film" aria-hidden="true"><video id="fv" muted playsinline preload="none" tabindex="-1" disablepictureinpicture></video><div class="shade"></div></div>
<main>
  <div class="title">
    <svg class="mark" viewBox="0 0 32 32" aria-hidden="true">
      <rect x="6" y="6" width="20" height="20" fill="currentColor"/>
      <rect x="6" y="6" width="20" height="20" fill="currentColor" opacity=".5" transform="rotate(45 16 16)"/>
    </svg>
    <h1 aria-label="המסכם"><span aria-hidden="true" style="--r:-10deg;--d:.1s">ה</span><span aria-hidden="true" style="--r:-5deg;--d:.05s">מ</span><span aria-hidden="true" style="--r:0deg;--d:0s">ס</span><span aria-hidden="true" style="--r:5deg;--d:.05s">כ</span><span aria-hidden="true" style="--r:10deg;--d:.1s">ם</span></h1>
  </div>
  <form id="f" autocomplete="on">
    <label class="vh" for="p">סיסמה</label>
    <div class="field"><input id="p" type="password" autocomplete="current-password" placeholder="סיסמה"><button id="b" type="submit">כניסה</button></div>
    <label class="remember"><input id="r" type="checkbox" checked>לזכור במכשיר הזה</label>
    <p class="msg" id="m" role="status" aria-live="polite"></p>
  </form>
</main>
<script>
/* הסרטון קודם לכול: מתחיל עוד לפני שהתוכן המוצפן ירד, ורק אחריו מופיע שדה הסיסמה.
   במכשיר שהסיסמה שמורה בו הפענוח רץ ברקע, והאתר נפתח ישר מהסרטון. */
var GATE=(function(){
  var B=document.body, v=document.getElementById('fv'), film=document.getElementById('film');
  var saved=null; try{ saved=localStorage.getItem('hm:k'); }catch(e){}
  var kind=innerWidth/innerHeight<.8?'tall':'wide', played=false, named=false, over=false, html=null, asked=false, wait=0;
  var c=navigator.connection, slow=c&&(c.saveData||/2g/.test(c.effectiveType||''));
  var calm=matchMedia('(prefers-reduced-motion: reduce)').matches, deep=!!location.hash.replace('#','');
  /* אחרי רענון לגרסה חדשה: ישר לאתר, בלי הסרטון */
  try{ if(sessionStorage.getItem('hm:skip')){ deep=true; sessionStorage.removeItem('hm:skip'); } }catch(e){}
  film.style.backgroundImage='url("img/intro-'+kind+'.jpg")';
  function name(){ if(!named){ named=true; void B.offsetWidth; B.classList.add('named'); } }
  function ask(){
    if(asked) return; asked=true;
    B.classList.remove('bare'); name(); B.classList.add('ask'); void B.offsetWidth; B.classList.add('in');
    if(matchMedia('(hover: hover) and (pointer: fine)').matches) document.getElementById('p').focus({preventScroll:true});
  }
  function write(){
    try{ sessionStorage.setItem('hm:film','1'); }catch(e){}
    var h=html; html=null; document.open(); document.write(h); document.close();
  }
  function go(){
    if(html===null) return;
    if(B.classList.contains('bare')||calm) return write();
    B.classList.add('leave'); setTimeout(write,480);
  }
  /* סוף הסרטון, או דילוג */
  function end(){
    if(over) return; over=true; clearTimeout(wait); name();
    if(!saved) return ask();
    if(html!==null) go();
  }
  function still(){ if(played||over) return; played=true; clearTimeout(wait); v.remove(); name(); setTimeout(end,saved?1500:1000); }
  function tick(){
    if(over) return;
    if(v.currentTime>=2.72) name();
    if(v.ended||v.currentTime>=(saved?4.5:4.1)) return end();
    requestAnimationFrame(tick);
  }
  if(saved&&deep){ B.classList.add('bare'); over=true; }
  else if(calm||deep){ v.remove(); name(); end(); }
  else {
    ['pointerdown','keydown','wheel'].forEach(function(n){ addEventListener(n,end,{once:true,passive:true}); });
    if(slow) still();
    else {
      v.muted=true; v.addEventListener('error',still);
      v.addEventListener('canplaythrough',function(){
        if(played||over) return;
        var q=v.play();
        (q&&q.then?q:Promise.resolve()).then(function(){ if(played) return; played=true; clearTimeout(wait); v.className='on'; tick(); },still);
      },{once:true});
      wait=setTimeout(still,4000);
      v.src='img/intro-'+kind+'.mp4'; v.load();
    }
  }
  return {saved:saved,
    ready:function(h){ html=h; if(over||asked) go(); },
    fail:function(){ saved=null; if(over) ask(); }};
})();
</script>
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
    b.disabled=true; GATE.fail(); return;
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
        GATE.ready(html);
      })
      .catch(function(){
        b.disabled=false;
        try{ localStorage.removeItem(KEY); }catch(e){}
        if(quiet){ GATE.fail(); return; }
        m.textContent='הסיסמה לא נכונה. אפשר לנסות שוב.'; p.select();
      });
  }

  f.addEventListener('submit', function(e){
    e.preventDefault();
    var pw=p.value; if(!pw) return;
    open_(pw,false);
  });

  if(GATE.saved) open_(GATE.saved,true);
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
