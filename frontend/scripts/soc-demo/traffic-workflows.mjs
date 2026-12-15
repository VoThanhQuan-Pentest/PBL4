import { setTimeout as delay } from 'node:timers/promises';

const trio = ['A1', 'A2', 'B1'];
const healthy = [200, 200, 200];
const same = (actual, expected) => actual.length === expected.length &&
  actual.every((value, index) => value === expected[index]);
const details = {
  one: 'Thu hồi đúng phiên nguồn A1 trên ca gốc. Giữ A2 và B1.',
  all: 'Thu hồi các phiên của tài khoản thử A trên ca gốc.',
  lock: 'Khóa tài khoản thử A trong 15 phút trên SOC.',
  ttl: 'Chặn IP public của lượt này trong 15 phút trên SOC.',
  release: 'Chặn IP public của lượt này trên SOC và giữ block để kiểm tra.'
};

export async function runCase({ item, browser, accounts, checkpoint, signal,
  pause = ms => delay(ms, undefined, { signal }), observationMs = 130000 }) {
  const request = (label, step) => browser.request(label, step);
  async function check(labels = trio) {
    const statuses = [];
    for (const label of labels) statuses.push((await request(label, 'probe')).status);
    return statuses;
  }
  const expect = (condition, reason) => {
    if (!condition) throw Error(reason);
  };

  if (item.id.startsWith('R13.')) {
    const result = await request('GUEST', item.decoy);
    expect(result.status === 404 && result.noStore, 'DECOY_HTTP_MISMATCH');
    expect(result.requestId, 'REQUEST_ID_MISSING');
    expect(await checkpoint('Đối chiếu mồi, event nguồn và Guest trên SOC.'), 'SOC_CHECK_NOT_CONFIRMED');
    return;
  }

  const labels = item.id === 'R01' ? ['A1'] : trio;
  for (const label of labels) {
    const status = await browser.login(label, label === 'B1' ? accounts.B : accounts.A);
    expect(status === 200, 'BASELINE_LOGIN_MISMATCH');
  }
  expect(same(await check(labels), healthy.slice(0, labels.length)), 'BASELINE_HTTP_MISMATCH');

  if (item.id === 'R01') {
    const start = performance.now();
    for (let i = 0; i < 60; i++) {
      expect(performance.now() - start < 78000, 'RATE_SEND_TIMEOUT');
      const response = await request('A1', 'probe');
      if (response.status === 403) throw Error('UNEXPECTED_BLOCK');
      expect(response.status === 200, 'RATE_HTTP_MISMATCH');
    }
    expect(await checkpoint('Đối chiếu alert HTTP request rate trên SOC.'), 'SOC_CHECK_NOT_CONFIRMED');
    return;
  }

  const decoy = await request('A1', item.decoy ?? 'ADMIN_BACKUP');
  expect(decoy.status === 404 && decoy.noStore, 'DECOY_HTTP_MISMATCH');
  expect(decoy.requestId, 'REQUEST_ID_MISSING');
  const kind = item.workflow;
  const ip = kind === 'ttl' || kind === 'release';
  const expected = ip ? [403, 403, 403] : kind === 'one' ? [401, 200, 200] : [401, 401, 200];
  expect(await checkpoint(details[kind], async () => same(await check(), expected)), 'RESPONSE_NOT_CONFIRMED');
  if (kind === 'all') {
    expect(await browser.login('A3', accounts.A) === 200, 'NEW_LOGIN_MISMATCH');
    expect(same(await check(), expected), 'ORIGINAL_SESSIONS_MISMATCH');
  }
  if (kind === 'lock') {
    expect(await browser.login('A3', accounts.A) === 401, 'LOCK_LOGIN_MISMATCH');
    await browser.drop('A3');
    let attempted = false;
    expect(await checkpoint('Mở khóa A trên SOC, sau đó chọn K để thử đăng nhập mới.', async () => {
      if (attempted) return false;
      attempted = true;
      if (await browser.login('A3', accounts.A) !== 200) return false;
      return same(await check(), expected);
    }), 'ACCOUNT_RECOVERY_NOT_CONFIRMED');
  }
  if (ip) {
    const prompt = kind === 'ttl'
      ? 'Đợi SOC xác nhận hết TTL và ACK. Chọn K để kiểm tra phục hồi.'
      : 'Gỡ riêng block của lượt này lúc còn hiệu lực, đợi ACK rồi chọn K.';
    expect(await checkpoint(prompt, async () => same(await check(), healthy),
      kind === 'ttl' ? 17 * 60000 : undefined), 'IP_RECOVERY_NOT_CONFIRMED');
    if (kind === 'release') {
      await pause(observationMs);
      expect(await checkpoint('Đã qua khoảng theo dõi. Xác nhận SOC không có block mới, rồi chọn K.',
        async () => same(await check(), healthy)), 'IP_OBSERVATION_NOT_CONFIRMED');
    }
  }
  expect(await checkpoint('Đối chiếu evidence và History trên SOC trước khi kết thúc bài.'),
    'SOC_CHECK_NOT_CONFIRMED');
}
