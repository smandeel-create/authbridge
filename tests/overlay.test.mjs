// Browser test: a login form under a cookie-consent overlay (SpareRoom's OneTrust filter, 11-09) must be
// reported as covered, not as "no form" (which the daemon used to read as already signed in).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { chromium } from 'playwright-core';

const bg = fs.readFileSync(new URL('../extension/background.js', import.meta.url), 'utf8');
const abPageSrc = bg.slice(bg.indexOf('function abPage('));
const chromePath = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const haveChrome = fs.existsSync(chromePath);
const run = (page, op) => page.evaluate(`(${abPageSrc.replace(/;\s*$/, '')})(${JSON.stringify(op)}, {})`);

const FORM = '<form><input type="email" name="email" id="loginemail"><input type="password" name="password" id="loginpass"><button>Log in</button></form>';
const OVERLAY = (attrs) => `<div ${attrs} style="position:fixed;inset:0;background:rgba(0,0,0,.5);z-index:9"></div>`;

test('probe reports a login form hidden under an overlay', { skip: !haveChrome && 'Google Chrome not installed' }, async (t) => {
  const browser = await chromium.launch({ channel: 'chrome', headless: true });
  try {
    const page = await browser.newPage({ viewport: { width: 1000, height: 700 } });
    await t.test('no overlay: normal form', async () => {
      await page.setContent(FORM);
      const p = await run(page, 'probe');
      assert.equal(p.has_password, true); assert.equal(p.covered_form, false);
    });
    await t.test('OneTrust overlay: covered, cookie banner', async () => {
      await page.setContent(FORM + `<div id="onetrust-consent-sdk">${OVERLAY('class="onetrust-pc-dark-filter"')}</div>`);
      const p = await run(page, 'probe');
      assert.equal(p.has_password, false); assert.equal(p.covered_form, true); assert.equal(p.cookie_banner, true);
    });
    await t.test('other overlay: covered, not a cookie banner', async () => {
      await page.setContent(FORM + OVERLAY('id="promo"'));
      const p = await run(page, 'probe');
      assert.equal(p.covered_form, true); assert.equal(p.cookie_banner, false);
    });
    await t.test('signed-in page: nothing covered', async () => {
      await page.setContent('<h1>My account</h1>' + OVERLAY('id="onetrust-consent-sdk"'));
      const p = await run(page, 'probe');
      assert.equal(p.covered_form, false);
    });
  } finally { await browser.close(); }
});
