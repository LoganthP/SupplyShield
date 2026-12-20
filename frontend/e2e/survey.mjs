import { chromium } from 'playwright';
import { AxeBuilder } from '@axe-core/playwright';
const b = await chromium.launch();
const base = process.env.SS_URL || 'http://127.0.0.1:5173';
const all = (await (await fetch(base + '/api/scans')).json()).scans;
const scan = all.find(
  (s) =>
    s.status.startsWith('completed') && s.summary.total_components > 100 && s.summary.direct_components > 0,
);
if (!scan) throw Error('Need a completed inventory with at least 100 components');
const context = await b.newContext({ viewport: { width: 1440, height: 950 }, reducedMotion: 'reduce' });
const p = await context.newPage();
p.on('pageerror', (e) => console.log('ERROR', e.message));
p.on('response', (r) => {
  if (r.status() >= 400) console.log('HTTP', r.status(), r.url());
});
for (const key of process.argv.length > 2
  ? process.argv.slice(2)
  : [
      'overview',
      'dependencies',
      'journey',
      'intelligence',
      'licenses',
      'vulnerabilities',
      'scan',
      'sbom',
      'reports',
      'settings',
      'projects',
      'detail',
    ]) {
  const route = key === 'overview' ? '' : key === 'detail' ? 'scans/' + scan.id : key;
  const url = base + '/' + route + '?project=' + scan.project_id + '&scan_id=' + scan.id;
  await p.goto(url);
  await p
    .locator('h1')
    .first()
    .waitFor({ timeout: 6500 })
    .catch(() => {});
  await p.waitForTimeout(850);
  console.log(
    key,
    await p
      .locator('main')
      .innerText()
      .then((t) => t.slice(0, 95))
      .catch(() => 'missing'),
    await p.evaluate(() =>
      Math.round(performance.getEntriesByType('navigation')[0].domContentLoadedEventEnd),
    ),
  );
  await p.screenshot({
    path: '../docs/screenshots/' + key + '.png',
    fullPage: !['licenses', 'vulnerabilities'].includes(key),
  });
  const result = await new AxeBuilder({ page: p }).withTags(['wcag2a', 'wcag2aa']).analyze();
  console.log(
    'axe',
    result.violations.map((v) => [v.id, v.nodes.length, v.nodes[0].target[0].slice(0, 70)]),
  );
  await p.getByLabel('Switch theme').click();
  await p.setViewportSize({ width: 390, height: 844 });
  await p.waitForTimeout(360);
  const width = await p.evaluate(() => document.documentElement.scrollWidth);
  console.log('mobile', width);
  if (['overview', 'dependencies'].includes(key))
    await p.screenshot({ path: '../docs/screenshots/' + key + '-mobile.png', fullPage: true });
  await p.getByLabel('Switch theme').click();
  await p.setViewportSize({ width: 1440, height: 950 });
}
await b.close();
