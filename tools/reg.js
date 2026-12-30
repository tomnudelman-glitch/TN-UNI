const { chromium } = require('playwright');
(async () => {
  const b = await chromium.launch();
  const p = await b.newPage();
  const errs = [];
  p.on('console', m => { if (m.type() === 'error') errs.push(m.text()); });
  p.on('pageerror', e => errs.push('PAGEERROR ' + e.message));
  await p.goto('http://localhost:8099/', { waitUntil: 'load' });
  // validate data model inside the page
  const rep = await p.evaluate(() => {
    const out = { bad: [], courses: [], errors: [] };
    const MK = /\{\{([a-z0-9-]+)\|([^}]+)\}\}|\[\[([a-z0-9-]+)\|([^\]]+)\]\]/g;
    Object.keys(DATA).forEach(cid => {
      const d = DATA[cid];
      if (!d.topics) return;
      const T = d.terms || {}, ids = {};
      d.topics.forEach(t => {
        if (ids[t.id]) out.bad.push(cid + ': duplicate topic ' + t.id);
        ids[t.id] = 1;
        [t.tldr].concat(t.pts).forEach(line => {
          let m; MK.lastIndex = 0;
          while ((m = MK.exec(line))) {
            const id = m[1] || m[3];
            if (m[1] && !T[id] && !(window.GLOSS && GLOSS[id])) out.bad.push(cid + '/' + t.id + ': unknown term ' + id);
          }
        });
      });
      (d.quiz || []).forEach(q => {
        if (!ids[q.t]) out.bad.push(cid + ': quiz ' + q.id + ' points at missing topic ' + q.t);
        if (!q.a || q.a.length < 2) out.bad.push(cid + ': quiz ' + q.id + ' too few options');
        if (q.c < 0 || q.c >= q.a.length) out.bad.push(cid + ': quiz ' + q.id + ' bad c');
      });
      out.courses.push({ id: cid, topics: d.topics.length, terms: Object.keys(T).length, quiz: (d.quiz || []).length });
    });
    return out;
  });
  console.log(JSON.stringify(rep.courses));
  console.log('data problems', rep.bad);
  // click through every course and every view
  await p.evaluate(() => { state.home = false; state.map = 0; state.tl = 0; renderAll(); });
  await p.waitForTimeout(120);
  const courses = await p.evaluate(() => COURSES.map(c => c.id).filter(id => DATA[id] && DATA[id].topics));
  let views = 0;
  for (const c of courses) {
    await p.evaluate(id => { loadCourse(id); state.view = 'exam'; renderAll(); }, c);
    await p.waitForTimeout(60);
    const tabs = await p.$$eval('.tabs [data-view]', els => els.map(e => e.dataset.view));
    for (const v of tabs) {
      await p.click(`.tabs [data-view="${v}"]`); await p.waitForTimeout(40); views++;
      const t = await p.$eval('#content', e => e.textContent.trim().length);
      if (t < 20) errs.push(`empty view ${c}/${v}`);
    }
  }
  console.log('views OK', views);
  const ovf = await p.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  console.log('overflow', ovf);
  console.log('ERRORS', errs.slice(0, 12));
  await b.close();
})();
