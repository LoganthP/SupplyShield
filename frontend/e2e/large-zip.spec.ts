import { test, expect } from '@playwright/test';
import { statSync } from 'node:fs';

const base = 'http://127.0.0.1:18082';

test('oversized ZIP is blocked before upload', async ({ page }) => {
  await page.goto(base + '/scan');
  await page.getByText('ZIP Archive', { exact: true }).click();
  await expect(page.getByText(/ZIP limit/)).toBeVisible();
  await page.locator('input[type=file]').evaluate((input: HTMLInputElement) => {
    const transfer = new DataTransfer();
    const file = new File(['x'], 'oversized.zip');
    Object.defineProperty(file, 'size', { value: Number.MAX_SAFE_INTEGER });
    transfer.items.add(file);
    input.files = transfer.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  });
  await expect(page.getByRole('alert')).toContainText('ZIP limit');
  await expect(page.getByRole('button', { name: /Start Security Scan/ })).toBeDisabled();
});

test('large ZIP reaches the worker intact through the browser', async ({ page, request }) => {
  test.skip(!process.env.SS_TEST_ZIP || process.env.SS_WRITE_TESTS !== 'isolated');
  test.setTimeout(1050000);
  const file = process.env.SS_TEST_ZIP!;
  const size = statSync(file).size;
  const limits = await (await request.get(base + '/api/uploads/limits')).json();
  expect(size).toBeGreaterThan(limits.part);
  const offsets: number[] = [];
  page.on('response', (response) => {
    const url = new URL(response.url());
    if (url.pathname === '/api/uploads/zip' && response.ok())
      offsets.push(Number(url.searchParams.get('offset')));
  });
  await page.goto(base + '/scan');
  await page.getByText('ZIP Archive', { exact: true }).click();
  await expect(page.getByText(/ZIP limit/)).toBeVisible();
  await page.locator('input[type=file]').setInputFiles(file);
  await page.getByRole('button', { name: /Start Security Scan/ }).click();
  await page.waitForURL('**/scans/*', { timeout: 90000 });
  expect(offsets).toEqual(Array.from({ length: Math.ceil(size / limits.part) }, (_, i) => i * limits.part));
  const id = page.url().split('/').at(-1);
  console.log('Scan', id, 'parts', offsets.length, 'bytes', size);
  const read = async () => (await request.get(base + '/api/scans/' + id)).json();
  await expect
    .poll(async () => (await read()).status, {
      timeout: 940000,
      intervals: [3000],
    })
    .toMatch(/^(completed|failed|cancelled)/);
  const scan = await read();
  console.log(
    scan.status,
    scan.summary.total_components,
    'components',
    scan.summary.total_vulnerabilities,
    'findings',
    scan.warnings,
    scan.error_message,
  );
  expect(scan.status).toMatch(/^completed/);
  expect(scan.summary.total_components).toBeGreaterThan(0);
  const graph = await (await request.get(base + '/api/scans/' + id + '/dependencies')).json();
  expect(graph.components).toHaveLength(scan.summary.total_components);
});
