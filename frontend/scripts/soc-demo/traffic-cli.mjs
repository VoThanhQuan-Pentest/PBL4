import { emitKeypressEvents } from 'node:readline';
import { createInterface as createPrompt } from 'node:readline/promises';
import { stdin, stdout } from 'node:process';
import { randomUUID } from 'node:crypto';
import { appendFileSync, writeFileSync, renameSync, readFileSync } from 'node:fs';
import { mkdir, statfs } from 'node:fs/promises';
import { cpus, freemem, tmpdir, homedir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { baseline, cases, catalogHash, origin, selectCases } from './traffic-catalog.mjs';
import { runCase } from './traffic-workflows.mjs';

const version = '1.0.0';
let source = 'workspace';
try {
  const release = JSON.parse(readFileSync(new URL('./release.json', import.meta.url)));
  if (/^[a-f0-9]{7,40}$/.test(release.source)) source = release.source;
} catch (error) {
  if (error.code !== 'ENOENT') throw error;
}
const eventCodes = /^[A-Z_]{3,40}$/;
const safeCode = error => eventCodes.test(error?.message ?? '') ? error.message : 'RUNNER_ERROR';
const menu = () => cases.forEach((item, i) => console.log(
  `${i + 1}. [${item.id}] ${item.name}${item.fixture ? ' (chỉ fixture)' : ''}` +
  (item.rule ? ` · ${item.rule.rule_id} · ${item.rule.from}/${item.rule.interval}` : '') +
  (item.rule?.threshold ? ` · ngưỡng ${JSON.stringify(item.rule.threshold)}` : '') +
  (item.detail ? ` · ${item.detail}` : '')
));
function preview(items) {
  const run = items.filter(item => !item.fixture);
  console.log(`Đích ${origin} · nguồn ${source} · catalog ${catalogHash.slice(0, 12)}`);
  console.log('Thứ tự:', run.length ? [baseline, ...run].map(item => item.id).join(' → ') : 'Không có bài live');
  console.log('Bỏ qua:', items.filter(item => item.fixture).map(item => item.id).join(', ') || '—');
  const budget = run.length ? baseline.budget + run.reduce((sum, item) => sum + item.budget, 0) : 0;
  console.log(`Trần ${budget} request. Điểm chờ SOC tối đa 10 phút mỗi bước; V04-T có thêm thời gian TTL.`);
  console.log('R01 phát tối đa 78 giây; giữa các bài live chờ tối thiểu 130 giây kể từ request cuối.');
}

async function password(label, signal) {
  signal.throwIfAborted();
  stdout.write(`Mật khẩu CUSTOMER ${label}: `);
  emitKeypressEvents(stdin);
  stdin.setRawMode(true);
  stdin.resume();
  let value = '';
  try {
    return await new Promise((resolve, reject) => {
      function finish(error) {
        stdin.off('keypress', onKey);
        signal.removeEventListener('abort', onAbort);
        if (error) reject(error);
        else resolve(value);
      }
      const onAbort = () => finish(signal.reason);
      function onKey(char, key = {}) {
        if (key.ctrl && ['c', 'd', 'z'].includes(key.name)) return finish(Error('OPERATOR_STOPPED'));
        if (['return', 'enter'].includes(key.name)) return finish();
        if (key.name === 'backspace') value = Array.from(value).slice(0, -1).join('');
        else if (!key.ctrl && !key.meta && char && !/[\u0000-\u001f\u007f]/.test(char) && value.length + char.length <= 128)
          value += char;
      }
      stdin.on('keypress', onKey);
      signal.addEventListener('abort', onAbort, { once: true });
    });
  } finally {
    stdin.setRawMode(false);
    stdin.pause();
    stdout.write('\n');
  }
}

async function resources(directories, controller) {
  const mib = 1048576;
  let low = 0, high, previous;
  async function sample(start) {
    const memory = freemem() / mib;
    const free = Math.min(...await Promise.all(directories.map(async path => {
      const { bavail, bsize } = await statfs(path);
      return bavail * bsize / mib;
    })));
    if (!(memory > 0) || !Number.isFinite(free)) throw Error('RESOURCE_UNKNOWN');
    if (start && (memory < 2048 || free < 2048)) throw Error('RESOURCE_START_BLOCKED');
    low = memory < 1024 ? low + 1 : 0;
    const current = cpus().reduce((sum, { times }) => {
      sum.idle += times.idle;
      sum.total += Object.values(times).reduce((a, b) => a + b, 0);
      return sum;
    }, { idle: 0, total: 0 });
    if (previous && current.total > previous.total) {
      const busy = 1 - (current.idle - previous.idle) / (current.total - previous.total);
      high = busy > 0.9 ? high ?? performance.now() : undefined;
    }
    previous = current;
    if (low >= 3 || free < 512 || high !== undefined && performance.now() - high >= 60000)
      throw Error('RESOURCE_RUNTIME_BLOCKED');
  }
  await sample(true);
  let active = false;
  return setInterval(async () => {
    if (active || controller.signal.aborted) return;
    active = true;
    try { await sample(false); }
    catch (error) { controller.abort(Error(safeCode(error))); }
    finally { active = false; }
  }, 5000);
}

async function interactive() {
  if (!stdin.isTTY || !stdout.isTTY) throw Error('TERMINAL_REQUIRED');
  const controller = new AbortController();
  const { signal } = controller;
  const stop = () => controller.abort(Error('OPERATOR_STOPPED'));
  process.on('SIGINT', stop);
  let prompt;
  let browser, guard, deadline, folder;
  let current = 'BASE';
  let result = 0;
  let closing = false;
  const outcomes = [];
  let selected = [];
  const runId = randomUUID();
  const startedAt = new Date().toISOString();
  function ask(text, timeout = 600000) {
    prompt ??= createPrompt({ input: stdin, output: stdout });
    if (!prompt.listenerCount('SIGINT')) prompt.on('SIGINT', stop);
    return prompt.question(text, { signal: AbortSignal.any([signal, AbortSignal.timeout(timeout)]) });
  }

  function record(event) {
    appendFileSync(join(folder, 'events.ndjson'),
      JSON.stringify({ at: new Date().toISOString(), case: current, ...event }) + '\n', { mode: 0o600 });
    if (event.type === 'http') console.log(`[${current}] ${event.context} ${event.step} ${event.status} · ${event.requestId ?? 'thiếu request ID'}`);
  }
  function outcome(status, reason, requests = 0) {
    outcomes.push({ id: current, status, reason, requests });
    record({ type: 'case_end', status, reason, requests });
  }
  async function checkpoint(message, verify, timeout = 600000) {
    const end = performance.now() + timeout;
    let checks = 0;
    console.log(message);
    while (performance.now() < end) {
      let answer;
      try {
        answer = (await ask(verify ? '[K] kiểm tra / [N] tiếp / [S] bỏ / [Q] dừng: '
          : '[N] xác nhận / [S] bỏ / [Q] dừng: ', Math.max(1, Math.ceil(end - performance.now())))).trim().toUpperCase();
      } catch (error) {
        signal.throwIfAborted();
        if (error.name === 'AbortError') return false;
        throw error;
      }
      if (answer === 'Q') { stop(); signal.throwIfAborted(); }
      if (answer === 'S') return false;
      if (answer === 'N' && !verify) return true;
      if (answer === 'N' && verify) return false;
      if (answer === 'K' && verify && checks++ < 5) {
        if (await verify()) return true;
        console.log('Kết quả HTTP chưa khớp.');
        if (checks === 5) return false;
      }
    }
    return false;
  }
  function summarize() {
    const summary = { schemaVersion: 1, version, source, catalogHash, runId, origin,
      startedAt, endedAt: new Date().toISOString(), outcomes };
    const files = {
      'summary.json': JSON.stringify(summary, null, 2) + '\n',
      'summary.txt': [`Flare Demo Traffic ${version} · ${runId}`, `Đích ${origin} · nguồn ${source}`,
        `${startedAt} → ${summary.endedAt}`,
        'Quan sát HTTP. Verdict do SOC đối chiếu riêng.',
        ...outcomes.map(item => `${item.id} ${item.status} ${item.reason} · ${item.requests} request`), ''].join('\n')
    };
    for (const [name, body] of Object.entries(files)) {
      const target = join(folder, name);
      writeFileSync(target + '.tmp', body, { flag: 'wx', mode: 0o600 });
      renameSync(target + '.tmp', target);
    }
  }

  try {
    menu();
    const items = selectCases(await ask('Chọn mã, số, dải số hoặc all: '));
    selected = items;
    preview(items);
    if ((await ask('Nhập C để bắt đầu: ')).trim().toUpperCase() !== 'C') return 3;
    const live = items.filter(item => !item.fixture);
    const accounts = {};
    for (const label of new Set(live.flatMap(item => item.accounts ?? []))) {
      const username = (await ask(`Tên đăng nhập CUSTOMER ${label}: `)).trim();
      prompt.close();
      prompt = undefined;
      const secret = await password(label, signal);
      if (!username || username.length > 100 || !secret || !secret.trim()) throw Error('CREDENTIAL_INPUT_INVALID');
      accounts[label] = { username, password: secret };
    }
    if (accounts.B && accounts.A.username.toLowerCase() === accounts.B.username.toLowerCase())
      throw Error('TWO_ACCOUNTS_REQUIRED');

    const root = join(process.env.LOCALAPPDATA || join(homedir(), '.local', 'state'), 'FlareDemoTraffic', 'runs');
    await mkdir(root, { recursive: true, mode: 0o700 });
    const runFolder = join(root, runId);
    await mkdir(runFolder, { mode: 0o700 });
    folder = runFolder;
    console.log('Báo cáo:', folder);
    for (const item of items.filter(item => item.fixture)) {
      current = item.id;
      outcome('SKIPPED', 'FIXTURE_ONLY');
      result = 5;
    }
    if (!live.length) return result;

    current = 'BASE';
    guard = await resources([tmpdir(), folder], controller);
    deadline = setTimeout(() => controller.abort(Error('RUN_DEADLINE')), 4 * 3600000);
    const { openBrowser } = await import('./traffic-browser.mjs');
    browser = await openBrowser({ origin, signal, record });
    browser.onDisconnect(() => { if (!closing && !signal.aborted) controller.abort(Error('BROWSER_CLOSED')); });
    browser.budget(baseline.budget);
    if ((await browser.request('GUEST', 'health')).status !== 200) throw Error('PREFLIGHT_HTTP_FAILED');
    await browser.reset(false);
    outcome('TRAFFIC_COMPLETED', 'BASELINE_HTTP_200', browser.total);

    for (const item of live) {
      current = item.id;
      const startCount = browser.total;
      record({ type: 'case_start', decoy: item.decoy ?? (item.workflow ? 'ADMIN_BACKUP' : null) });
      try {
        const wait = Math.max(0, browser.lastDispatch + 130000 - performance.now());
        if (item !== live[0] && wait) {
          console.log(`Nghỉ ${Math.ceil(wait / 1000)} giây để tách cửa sổ phát hiện.`);
          await delay(Math.ceil(wait), undefined, { signal });
        }
        browser.budget(item.budget);
        const canary = await browser.request('GUEST', 'health');
        if (canary.status !== 200) throw Error('CANARY_HTTP_FAILED');
        const requiresIp = ['ttl', 'release'].includes(item.workflow);
        const checklist = 'Xác nhận pipeline READY, can_start, không còn validation run đang chạy và rule đã đồng bộ.';
        const ipCheck = ' Đối chiếu public IP theo request ID canary/access event; IP phải khác đường quản trị SOC.';
        if (!canary.requestId) throw Error('REQUEST_ID_MISSING');
        if (!await checkpoint(checklist + (requiresIp ? ipCheck : ''))) {
          outcome('SKIPPED', 'SOC_PREFLIGHT_NOT_CONFIRMED', browser.total - startCount);
          result = 5;
          await browser.reset(false);
          continue;
        }
        await browser.drop('GUEST');
        await runCase({ item, browser, accounts, checkpoint, signal });
        await browser.reset(true);
        outcome('TRAFFIC_COMPLETED', 'HTTP_OBSERVATIONS_RECORDED', browser.total - startCount);
      } catch (error) {
        signal.throwIfAborted();
        const code = safeCode(error);
        if (!['HTTP_UNAVAILABLE', 'RUNNER_ERROR'].includes(code) && !error.code) {
          outcome('INCONCLUSIVE', code, browser.total - startCount);
          result = 5;
          await browser.reset(false);
          if (['ttl', 'release'].includes(item.workflow) ||
              ['UNEXPECTED_BLOCK', 'CANARY_HTTP_FAILED', 'LOGIN_UNCERTAIN', 'RATE_LIMITED', 'CUSTOMER_REQUIRED'].includes(code)) break;
        } else throw error;
      }
    }
    return result;
  } catch (error) {
    const code = safeCode(signal.aborted ? signal.reason : error);
    console.error(code);
    if (folder) {
      try { outcome(code === 'OPERATOR_STOPPED' ? 'STOPPED' : 'ERROR', code); }
      catch { console.error('REPORT_WRITE_FAILED'); }
    }
    if (code === 'OPERATOR_STOPPED') return 3;
    return !browser ? 2 : 4;
  } finally {
    closing = true;
    clearInterval(guard);
    clearTimeout(deadline);
    prompt?.close();
    process.off('SIGINT', stop);
    await browser?.close();
    if (folder) {
      try {
        for (const item of selected) {
          if (outcomes.some(entry => entry.id === item.id)) continue;
          current = item.id;
          outcome('SKIPPED', 'RUN_ENDED_BEFORE_CASE');
        }
        summarize();
      }
      catch { console.error('REPORT_WRITE_FAILED'); process.exitCode = 4; }
    }
  }
}

try {
  const [flag, ...args] = process.argv.slice(2);
  if (flag === '--version' && !args.length) console.log(`${version} ${source}`);
  else if (flag === '--list' && !args.length) menu();
  else if (flag === '--plan' && args.length === 1) preview(selectCases(args[0]));
  else if (!flag) {
    const result = await interactive();
    process.exitCode ||= result;
  } else throw Error('ARGUMENTS_INVALID');
} catch (error) {
  console.error(safeCode(error));
  process.exitCode = 2;
}
