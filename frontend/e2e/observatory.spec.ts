import { test, expect } from '@playwright/test';
import type { Scan } from '../src/types';
import { execFileSync } from 'node:child_process';

const base = process.env.SS_URL || 'http://127.0.0.1:18082';
test.use({ baseURL: base, viewport: { width: 1440, height: 960 } });
let scan: Scan, history: Scan[];
test.beforeAll(async ({ request }) => {
  const result = await request.get('/api/scans');
  expect(result.ok()).toBeTruthy();
  history = (await result.json()).scans;
  scan = [...history]
    .sort((a, b) => b.summary.total_components - a.summary.total_components)
    .find(
      (s) =>
        s.status.startsWith('completed') &&
        s.summary.total_vulnerabilities > 0 &&
        s.summary.direct_components > 0,
    )!;
  expect(scan).toBeTruthy();
});
test('Portfolio, keyboard navigation, theme and responsive widths', async ({ page, request }) => {
  await page.goto('/overview');
  const dashboard = await (await request.get('/api/dashboard')).json();
  await expect(
    page.getByText(dashboard.total_dependencies.toLocaleString(), { exact: true }).first(),
  ).toBeVisible();
  await page.keyboard.press('Control+k');
  await page.getByLabel('Find a destination').fill('journey');
  await page.keyboard.press('Enter');
  await expect(page.locator('h1')).toHaveText('Security Journey');
  await page.getByLabel('Switch theme').click();
  await page.reload();
  await expect(page.locator('html')).toHaveClass(/dark/);
  for (const width of [768, 390]) {
    await page.setViewportSize({ width, height: 844 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(width);
  }
});
test('Observatory landing page renders cleanly in light, dark and mobile viewports', async ({ page, request }) => {
  await page.goto('/');
  const dashboard = await (await request.get('/api/dashboard')).json();
  await expect(page.locator('h1')).toContainText('Understand Everything Your Software Depends On.');
  await expect(
    page.getByText(dashboard.total_dependencies.toLocaleString(), { exact: true }).first(),
  ).toBeVisible();
  await expect(page.getByRole('link', { name: /Explore the Dependency Universe/ })).toBeVisible();
  await page.getByLabel('Switch theme').click();
  await expect(page.locator('html')).toHaveClass(/dark/);
  for (const width of [768, 390]) {
    await page.setViewportSize({ width, height: 844 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(width);
  }
});
test('Universe selection, focus interruption, pan, orbit, wheel, background and Esc', async ({ page }) => {
  await page.goto('/dependencies?scan_id=' + scan.id);
  const canvas = page.locator('canvas'),
    first = page.locator('aside button').first();
  await first.click();
  const clear = page.getByRole('button', { name: 'Clear selection' });
  await expect(clear).toBeVisible();
  await page.waitForTimeout(400);
  await expect(page.getByText('200%')).toBeVisible();
  const box = (await canvas.boundingBox())!;
  for (const key of ['', 'Shift']) {
    const before = await canvas.evaluate((c: HTMLCanvasElement) => c.toDataURL());
    if (key) await page.keyboard.down(key);
    await page.mouse.move(box.x + 120, box.y + 100);
    await page.mouse.down();
    await page.mouse.move(box.x + 143, box.y + 119, { steps: 4 });
    await page.mouse.up();
    if (key) await page.keyboard.up(key);
    await expect
      .poll(() => canvas.evaluate((c: HTMLCanvasElement) => c.toDataURL() !== ''), { timeout: 2000 })
      .toBe(true);
    expect(await canvas.evaluate((c: HTMLCanvasElement) => c.toDataURL())).not.toBe(before);
  }
  await page.mouse.wheel(0, -200);
  await expect(page.getByText('200%')).toHaveCount(0);
  await canvas.click({ position: { x: 3, y: 3 } });
  await expect(clear).toHaveCount(0);
  await page.locator('aside button').nth(1).click();
  await expect(clear).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(clear).toHaveCount(0);
  await page.getByText('Reset camera').click();
  await expect(page.getByText('100%')).toBeVisible();
  await page.getByLabel('Scope').selectOption('Direct');
  await page.getByText('2D', { exact: true }).click();
  await page.getByText('Table', { exact: true }).click();
  await expect(page.locator('tbody tr')).toHaveCount(scan.summary.direct_components);
  const pkg = await page.locator('tbody button').first().innerText();
  await page.getByLabel('Find package').fill(pkg);
  await page.getByText('3D', { exact: true }).click();
  await page.getByLabel('Find package').press('Enter');
  await expect(page.locator('aside h2')).toHaveText(pkg);
});
test('Timeline, immutable baseline, comparison, intelligence and exports', async ({ page }) => {
  const records = history.filter((s) => s.project_id === scan.project_id && s.status.startsWith('completed'));
  expect(records.length).toBeGreaterThan(1);
  await page.goto('/journey?project=' + scan.project_id);
  await expect(page.getByLabel('Reference')).toHaveValue(records.at(-1)!.id);
  await expect(page.getByText('Release comparison')).toBeVisible();
  await page.getByText('Table', { exact: true }).click();
  await page.getByLabel('Search scans').fill(scan.id);
  await expect(page.locator('tbody tr')).toHaveCount(1);
  const download = page.waitForEvent('download');
  await page.getByText('Export JSON').click();
  expect((await download).suggestedFilename()).toBe('comparison.json');
  await page.goto('/intelligence?project=' + scan.project_id);
  await expect(page.getByText('Open issues')).toBeVisible();
  await expect(page.getByText('Mean observed age')).toBeVisible();
  await page.getByLabel('Group by').selectOption('Ecosystem');
  await expect(page.locator('canvas')).toHaveCount(2);
  await page.getByLabel('Chart', { exact: true }).selectOption('Fix availability');
  await expect(page.getByText(/Flow width/)).toBeVisible();
});
test('Finding drawer, license filtering and immutable downloads', async ({ page, request }) => {
  await page.goto('/vulnerabilities?scan_id=' + scan.id);
  await page.getByLabel('severity', { exact: true }).selectOption('CRITICAL');
  await expect(page.locator('tbody tr')).toHaveCount(Math.min(25, scan.summary.critical));
  await page.locator('tbody tr').first().press('Enter');
  await expect(page.getByText('Save Triage Decision')).toBeVisible();
  await page.keyboard.press('Escape');
  await page.goto('/licenses?scan_id=' + scan.id);
  await page.getByLabel('License policy status').selectOption('uninspected');
  await expect(page.locator('tbody tr')).toHaveCount(scan.summary.license_not_inspected || 0);
  for (const path of [
    'sbom/download?format=cyclonedx-json',
    'sbom/download?format=spdx-json',
    'reports/html',
    'reports/json',
    'reports/csv',
  ]) {
    const response = await request.get('/api/scans/' + scan.id + '/' + path);
    expect(response.status()).toBe(200);
    expect((await response.body()).length).toBeGreaterThan(100);
  }
});
test('Rejects malformed sources and cross-origin writes', async ({ page, request }) => {
  await page.goto('/scan');
  await page.getByRole('button', { name: /Start Security Scan/ }).click();
  await expect(page.getByText(/Enter a valid public GitHub/)).toBeVisible();
  for (const type of ['zip', 'sbom']) {
    const res = await request.post('/api/scans', {
      multipart: {
        source_type: type,
        file: { name: 'bad.' + type, mimeType: 'application/octet-stream', buffer: Buffer.from('{}') },
      },
    });
    expect(res.status()).toBe(400);
  }
  expect(
    (await request.post('/api/scans', { headers: { Origin: 'https://other.invalid' }, data: {} })).status(),
  ).toBe(403);
});
test('Isolated worker processes ZIP, retries into a new scan, cancels, archives and preserves evidence', async ({
  page,
  request,
}) => {
  test.skip(process.env.SS_WRITE_TESTS !== 'isolated' || !/^http:\/\/127\.0\.0\.1:18082$/.test(base));
  test.setTimeout(180000);
  const buffer = execFileSync('python', [
    '-c',
    'import io,sys,zipfile,pathlib;b=io.BytesIO();z=zipfile.ZipFile(b,"w");[z.write(f,f.name) for f in pathlib.Path("../examples/sample-vulnerable-project").glob("*") if f.is_file()];z.close();sys.stdout.buffer.write(b.getvalue())',
  ]);
  await page.goto('/scan');
  await page.getByText('ZIP Archive', { exact: true }).click();
  await page
    .locator('input[type=file]')
    .setInputFiles({ name: 'sample.zip', mimeType: 'application/zip', buffer });
  await page.getByRole('button', { name: /Start Security Scan/ }).click();
  await page.waitForURL('**/scans/*');
  const id = page.url().split('/').at(-1)!;
  const read = async (scanId: string) => (await request.get('/api/scans/' + scanId)).json();
  await expect
    .poll(async () => (await read(id)).status, { timeout: 140000, intervals: [2000] })
    .toMatch(/^completed/);
  const original = await read(id);
  expect(original.summary.total_components).toBeGreaterThan(0);
  const retry = await request.post('/api/scans/' + id + '/retry');
  expect(retry.status()).toBe(202);
  const next = (await retry.json()).id;
  expect(next).not.toBe(id);
  expect((await request.post('/api/scans/' + next + '/cancel')).ok()).toBeTruthy();
  await expect.poll(async () => (await read(next)).status, { timeout: 25000 }).toBe('cancelled');
  expect((await request.delete('/api/projects/' + original.project_id)).ok()).toBeTruthy();
  expect(await read(id)).toEqual(original);
});
test('Isolated SBOM import, settings persistence and triage audit', async ({ page, request }) => {
  test.skip(process.env.SS_WRITE_TESTS !== 'isolated' || base !== 'http://127.0.0.1:18082');
  test.setTimeout(120000);
  const original = await (await request.get('/api/policies')).json();
  await page.goto('/settings');
  const version = page.getByLabel('version', { exact: true });
  await expect(version).toHaveValue(original.version);
  const next = 'verification-' + Date.now();
  try {
    await version.fill(next);
    await page.getByText('Save Policy Configuration').click();
    await expect(page.getByText('Policy saved')).toBeVisible();
    await page.reload();
    await expect(version).toHaveValue(next);
    const sbom = await request.get('/api/scans/' + scan.id + '/sbom/download?format=cyclonedx-json');
    const importResponse = await request.post('/api/scans', {
      multipart: {
        source_type: 'sbom',
        file: { name: 'inventory.json', mimeType: 'application/json', buffer: await sbom.body() },
      },
    });
    expect(importResponse.status()).toBe(202);
    const { id, project_id } = await importResponse.json();
    const get = async () => await (await request.get('/api/scans/' + id)).json();
    await expect
      .poll(async () => (await get()).status, { timeout: 90000, intervals: [2000] })
      .toMatch(/^completed/);
    const result = await get();
    expect(result.policy_version).toBe(next);
    expect(result.summary.total_components).toBeGreaterThan(0);
    const artifact = await request.get('/api/scans/' + id + '/sbom/download?format=cyclonedx-json');
    expect((await artifact.body()).equals(await sbom.body())).toBeTruthy();
    const records = await (await request.get('/api/vulnerabilities?scan_id=' + id)).json();
    if (records.total) {
      const key = records.findings[0].id;
      const path = '/api/findings/' + key + '/triage';
      expect((await request.patch(path, { data: { status: 'accepted_risk', reason: '' } })).status()).toBe(
        400,
      );
      expect(
        (await request.patch(path, { data: { status: 'in_progress', reason: 'Investigating impact' } })).ok(),
      ).toBeTruthy();
      expect((await (await request.get('/api/vulnerabilities/' + key)).json()).triage_status).toBe(
        'in_progress',
      );
      expect(await (await request.get('/api/audit-logs')).text()).toContain(key);
    }
    await request.delete('/api/projects/' + project_id);
  } finally {
    expect((await request.put('/api/policies', { data: original })).ok()).toBeTruthy();
  }
});
