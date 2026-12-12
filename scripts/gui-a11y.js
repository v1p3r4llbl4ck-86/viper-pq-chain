// SPDX-License-Identifier: Apache-2.0
// Automatic accessibility check of the page of `pqcd gui` with axe-core, in a
// headless Chromium: light and dark, every tab. Exit status 1 on a violation.
//
//   npm install playwright axe-core && npx playwright install chromium
//   pqcd gui --no-open --port 18731        # prints the address with its token
//   node scripts/gui-a11y.js 'http://127.0.0.1:18731/#t=<token>'
//
// It finds what a program can find (names, roles, contrast, structure). It is
// not a test with a screen reader.
const { chromium } = require('playwright');
const fs = require('fs');
const axe = fs.readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8');
const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'];
(async () => {
  const browser = await chromium.launch();
  const out = [];
  for (const scheme of ['light', 'dark']) {
    const ctx = await browser.newContext({ colorScheme: scheme, viewport: { width: 1280, height: 900 } });
    const page = await ctx.newPage();
    await page.goto(process.argv[2]);
    await page.waitForTimeout(1500);
    const run = async (label) => {
      await page.evaluate(axe);
      const r = await page.evaluate((tags) => window.axe.run(document, { runOnly: tags }), TAGS);
      for (const v of r.violations) {
        out.push({
          scheme, label, id: v.id, impact: v.impact, help: v.help, count: v.nodes.length,
          nodes: v.nodes.slice(0, 6).map((n) => n.target.join(' ') + ' :: ' +
            (n.failureSummary || '').split('\n').slice(1, 2).join('').trim().slice(0, 140)),
        });
      }
    };
    await run('start');
    const sel = '[role=tab], nav button, nav a';
    const info = await page.evaluate((s) => ({
      title: document.title,
      lang: document.documentElement.lang,
      tabs: [...document.querySelectorAll(s)].map((e) => e.textContent.trim()),
      h: [...document.querySelectorAll('h1,h2,h3')].map((e) => e.tagName + ':' + e.textContent.trim().slice(0, 40)),
    }), sel);
    if (scheme === 'light') console.log(JSON.stringify(info));
    const tabs = await page.$$(sel);
    for (let i = 0; i < tabs.length; i++) {
      try {
        await tabs[i].click();
        await page.waitForTimeout(400);
        await run('tab' + i);
      } catch (e) {
        out.push({ scheme, label: 'tab' + i, id: 'click-failed', impact: String(e).slice(0, 80), help: '', nodes: [], count: 0 });
      }
    }
    await ctx.close();
  }
  await browser.close();
  const seen = new Map();
  for (const v of out) {
    const k = v.id + '|' + v.nodes.join('|');
    if (!seen.has(k)) seen.set(k, { ...v, where: [] });
    seen.get(k).where.push(v.scheme + '/' + v.label);
  }
  for (const v of seen.values()) {
    console.log('[' + v.impact + '] ' + v.id + ' x' + v.count + ' (' + v.where.slice(0, 4).join(',') + ') ' + v.help);
    for (const n of v.nodes) console.log('   ' + n);
  }
  console.log('violations:', seen.size);
  process.exit(seen.size === 0 ? 0 : 1);
})();
