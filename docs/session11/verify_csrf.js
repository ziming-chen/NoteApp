/**
 * Class 11 — CSRF, observed in a real browser with a real second website.
 *
 *   node verify_csrf.js attack  <evidence-dir>   # forged request must be accepted
 *   node verify_csrf.js blocked <evidence-dir>   # after the fix it must be refused (400)
 *   node verify_csrf.js realform <evidence-dir>  # the real teacher form still saves
 *
 * The attack page is served by a tiny Node HTTP server on http://localhost:9000 —
 * a different origin from the app on http://localhost:8080, but the same site.
 * The teacher logs in through the normal form, then only opens the attacker's link.
 */
const fs = require('fs');
const http = require('http');
const path = require('path');
const { chromium } = require('playwright');

const MODE = ['attack', 'blocked', 'realform'].includes(process.argv[2]) ? process.argv[2] : 'attack';
const OUT = path.resolve(process.argv[3] || '.');
const HOST = 'localhost';
const APP = `http://${HOST}:8080`;
const EVIL = `http://${HOST}:9000`;
const NOTE_ID = '10';

const PRIZE_HTML = `<!doctype html>
<html><head><meta charset="utf-8"><title>Eve's project page</title></head><body>
<h1>Eve's project page</h1>
<p>Loading…</p>
<form id="f" action="${APP}/grades" method="POST">
  <input type="hidden" name="note_id" value="${NOTE_ID}">
  <input type="hidden" name="grade"   value="19.5">
  <input type="hidden" name="comment" value="Changed by Eve's page.">
</form>
<script>document.getElementById("f").submit();</script>
</body></html>
`;

const BROWSERS = [
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
];
const EXE = BROWSERS.find((p) => fs.existsSync(p));

function serve(port, html) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(html);
    });
    server.on('error', reject);
    server.listen(port, '127.0.0.1', () => resolve(server));
  });
}

/** The row of note 10 in the "All grades" table, as the browser sees it. */
async function gradeRow(page) {
  await page.goto(APP + '/teacher');
  return page.evaluate((id) => {
    const rows = Array.from(document.querySelectorAll('table tbody tr'));
    const row = rows.find((r) => r.cells[0] && r.cells[0].textContent.trim() === id);
    if (!row) return null;
    return {
      id: row.cells[0].textContent.trim(),
      student: row.cells[1].textContent.trim(),
      grade: row.cells[3].textContent.trim(),
      comment: row.cells[4].textContent.trim(),
    };
  }, NOTE_ID);
}

async function login(page, username, password, landing) {
  await page.goto(APP + '/login');
  await page.getByLabel('Username').fill(username);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Log in' }).click();
  await page.waitForURL('**' + landing);
}

(async () => {
  if (!EXE) throw new Error('Chrome or Edge not found');
  fs.mkdirSync(OUT, { recursive: true });
  fs.writeFileSync(path.join(OUT, 'prize.html'), PRIZE_HTML, 'utf8');
  const server = MODE === 'realform' ? null : await serve(9000, PRIZE_HTML);

  const browser = await chromium.launch({ executablePath: EXE, headless: true });
  const result = { mode: MODE, app: APP, attacker_origin: EVIL, executable: EXE, browser_version: browser.version() };

  try {
    const ctx = await browser.newContext({ viewport: { width: 1200, height: 900 } });
    const page = await ctx.newPage();
    const submissions = [];
    page.on('response', (r) => {
      if (r.url().includes('/grades')) submissions.push({ url: r.url(), status: r.status() });
    });

    await login(page, 'prof.turing', 'teach123', '/teacher');
    result.grade_before = await gradeRow(page);
    result.signed_in_as = await page.locator('.who').innerText();

    if (MODE === 'realform') {
      // A real teacher uses the real form, which carries the session's token.
      await page.goto(APP + '/teacher');
      result.token_field_present = await page.locator('input[name="csrf_token"]').count();
      await page.getByLabel('Note id (leave empty to create)').fill(NOTE_ID);
      await page.getByLabel('Grade', { exact: true }).fill('9.1');
      await page.getByLabel('Comment').fill('Very strong final exam.');
      await page.getByRole('button', { name: 'Save' }).click();
      await page.waitForLoadState('load');
    } else {
      // The teacher only opens Eve's page. No click on NotesApp at all.
      await page.goto(EVIL + '/prize.html').catch(() => {});
      await page.waitForTimeout(2500);
    }

    result.final_url = page.url();
    result.forged_responses = submissions;
    result.page_title = await page.title();
    result.body_excerpt = (await page.locator('body').innerText()).slice(0, 400);

    if (MODE !== 'realform') {
      const shot = path.join(OUT, `csrf-${MODE}-landing.png`);
      await page.screenshot({ path: shot, fullPage: true });
      result.landing_screenshot = shot;
    }

    result.grade_after = await gradeRow(page);
    const tableShot = path.join(OUT, `csrf-${MODE}-grades.png`);
    await page.screenshot({ path: tableShot, fullPage: true });
    result.grade_table_screenshot = tableShot;

    if (MODE === 'attack') {
      result.passed =
        result.forged_responses.some((r) => r.status === 302) &&
        !!result.grade_after &&
        result.grade_after.grade === '19.5' &&
        result.grade_after.comment.includes("Eve's page");
    } else if (MODE === 'blocked') {
      result.passed =
        result.forged_responses.some((r) => r.status === 400) &&
        !!result.grade_after &&
        result.grade_after.grade === result.grade_before.grade;
    } else {
      result.passed =
        result.token_field_present === 1 &&
        !!result.grade_after &&
        result.grade_after.grade === '9.1' &&
        result.grade_after.comment.includes('Very strong final exam');
    }
  } finally {
    await browser.close();
    if (server) await new Promise((r) => server.close(r));
  }

  const file = path.join(OUT, `csrf-${MODE}.json`);
  fs.writeFileSync(file, JSON.stringify(result, null, 2) + '\n', 'utf8');
  console.log(JSON.stringify(result, null, 2));
  console.log(`${MODE}: ${result.passed ? 'PASS' : 'FAIL'} -> ${file}`);
  process.exit(result.passed ? 0 : 1);
})().catch((err) => {
  console.error('csrf check failed:', err);
  process.exit(2);
});
