import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';

const origin = 'http://operations.fixture.test';
const template = await readFile(new URL(
  '../../../backend/src/main/resources/soc/operations-console.html', import.meta.url), 'utf8');
const pages = new Map([
  ['/backup', ['ADMIN_BACKUP', 'Bản sao lưu']],
  ['/users', ['INTERNAL_EXPORT', 'Bản xuất dữ liệu']],
  ['/server-config', ['SERVER_CONFIG', 'Cấu hình dịch vụ']]
]);
const assets = new Map(await Promise.all([
  ['operations-console-v2.css', 'text/css'],
  ['operations-console-v2.js', 'text/javascript']
].map(async ([file, contentType]) => [
  '/assets/' + file,
  { contentType, body: await readFile(new URL('../../public/assets/' + file, import.meta.url)) }
])));

async function fixture(context) {
  const requests = [];
  await context.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    requests.push({ origin: url.origin, path: url.pathname, method: request.method() });
    if (url.origin !== origin || request.method() !== 'GET') return route.abort();
    if (assets.has(url.pathname)) return route.fulfill(assets.get(url.pathname));
    const entry = pages.get(url.pathname);
    if (!entry) return route.abort();
    return route.fulfill({
      status: 404,
      contentType: 'text/html; charset=utf-8',
      headers: { 'Cache-Control': 'no-store' },
      body: template.replace('{{INITIAL_VIEW}}', entry[0])
    });
  });
  return requests;
}

test('the decoy destinations open the matching catalog and keep a responsive layout', async ({ page, context }) => {
  await fixture(context);
  for (const [path, [, title]] of pages) {
    expect((await page.goto(origin + path)).status()).toBe(404);
    await expect(page.getByRole('heading', { name: title, exact: true })).toBeVisible();
    await expect(page.locator('#records tr')).toHaveCount(3);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
      await page.evaluate(() => window.innerWidth));
  }
  await page.getByRole('button', { name: 'Sản phẩm', exact: true }).click();
  await expect(page.locator('#records tr')).toHaveCount(7);
  await page.getByRole('button', { name: 'Tiếp', exact: true }).click();
  await expect(page.locator('#records tr')).toHaveCount(2);
  await page.locator('#status-filter').selectOption('Hết hàng');
  await expect(page.locator('#records tr')).toHaveCount(1);
  await expect(page.getByText('Vợt Swift 720')).toBeVisible();
  await page.getByRole('button', { name: 'Xóa bộ lọc', exact: true }).click();
  await page.getByLabel('Tìm bản ghi').fill('bong tap');
  await expect(page.locator('#records tr')).toHaveCount(1);
  await expect(page.getByText('Bóng tập Strike 5')).toBeVisible();
});

test('mock admin changes and the audit log stay in one tab and make no requests', async ({ page, context }) => {
  const requests = await fixture(context);
  await page.goto(origin + '/backup');
  const before = requests.length;
  const nav = page.getByRole('navigation');
  await nav.getByRole('button', { name: 'Đơn hàng', exact: true }).click();
  await page.getByRole('button', { name: 'Chi tiết DH-2411', exact: true }).click();
  await page.locator('#record-status').selectOption('Đã giao');
  await page.getByRole('button', { name: 'Lưu bản ghi' }).click();
  await nav.getByRole('button', { name: 'Tổng quan', exact: true }).click();
  await expect(page.getByRole('button', { name: /Đơn chờ xử lý 1/ })).toBeVisible();

  await nav.getByRole('button', { name: 'Tài khoản', exact: true }).click();
  await page.getByRole('button', { name: 'Chi tiết TK-101', exact: true }).click();
  await page.locator('#record-status').selectOption('Đã khóa');
  await page.getByRole('button', { name: 'Lưu bản ghi' }).click();
  await expect(page.getByRole('row', { name: /TK-101/ })).toContainText('Đã khóa');

  await nav.getByRole('button', { name: 'Bản sao lưu', exact: true }).click();
  await page.getByRole('button', { name: 'Thêm bản ghi' }).click();
  await page.getByLabel('Tên bản sao').fill('Bản ghi <b>kiểm thử</b>');
  await page.getByLabel('Phạm vi').fill('Danh mục');
  await page.getByLabel('Dung lượng (MB)').fill('42');
  await page.getByRole('button', { name: 'Lưu bản ghi' }).click();
  await expect(page.getByText('Bản ghi <b>kiểm thử</b>', { exact: true })).toBeVisible();
  await expect(page.locator('#records b')).toHaveCount(0);
  await page.getByRole('button', { name: 'Chi tiết BKP-501', exact: true }).click();
  page.once('dialog', d => d.accept());
  await page.getByRole('button', { name: 'Xóa bản ghi', exact: true }).click();
  await expect(page.getByText('Bản ghi <b>kiểm thử</b>', { exact: true })).toHaveCount(0);

  await nav.getByRole('button', { name: 'Nhật ký vận hành', exact: true }).click();
  await expect(page.getByRole('row', { name: /Cập nhật bản ghi DH-2411/ })).toBeVisible();
  await expect(page.getByRole('row', { name: /Xóa bản ghi BKP-501/ })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Thêm bản ghi' })).toBeHidden();
  expect(await page.evaluate(async () => {
    try { await fetch('/isolation-check'); return true; } catch { return false; }
  })).toBe(false);
  expect(requests.slice(before)).toEqual([]);
  expect(await context.storageState()).toEqual({ cookies: [], origins: [] });

  const otherTab = await context.newPage();
  await otherTab.goto(origin + '/backup');
  await otherTab.getByRole('button', { name: 'Tài khoản', exact: true }).click();
  await expect(otherTab.getByRole('row', { name: /TK-101/ })).toContainText('Đang hoạt động');
  await page.reload();
  await nav.getByRole('button', { name: 'Tài khoản', exact: true }).click();
  await expect(page.getByRole('row', { name: /TK-101/ })).toContainText('Đang hoạt động');
});
