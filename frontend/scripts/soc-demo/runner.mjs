/** Private JSON-lines IPC. No SOC credentials, storageState, tracing, video or screenshots. */
import { decoyRoutes, readCommands, readFixtureFile } from './protocol.mjs';
import { readFile, statfs } from 'node:fs/promises';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const emit = value => process.stdout.write(JSON.stringify(value) + '\n');
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
let browser, contexts = new Map(), pages = new Map(), initialized = false, stopped = false;
let scenario, decoyPath;
let origin, requests = 0, active = 0, gate = Promise.resolve(), lastDispatch = 0;
let lowMemory = 0, highCpuSince, previousCpu, timer, deadline;
const inFlight = new WeakSet();

async function stop(code) {
  if (stopped) return;
  stopped = true; clearInterval(timer);
  await browser?.close().catch(() => {});
  emit({ type: 'stopped', code });
}
async function resourceCheck(startup = false) {
  const mem = await readFile('/proc/meminfo', 'utf8');
  const available = Number(mem.match(/^MemAvailable:\s+(\d+)/m)?.[1]) / 1024;
  const disk = await statfs('/');
  const freeMiB = disk.bavail * disk.bsize / 1048576;
  const usedPercent = 100 * (disk.blocks - disk.bfree) / disk.blocks;
  if (!Number.isFinite(available) || !Number.isFinite(freeMiB)) throw Error('RESOURCE_UNKNOWN');
  if (startup && (available < 4608 || freeMiB < 30720)) throw Error('RESOURCE_START_BLOCKED');
  lowMemory = available < 2048 ? lowMemory + 1 : 0;
  const ticks = (await readFile('/proc/stat', 'utf8')).split('\n')[0].trim().split(/\s+/).slice(1, 9).map(Number);
  const cpu = { total: ticks.reduce((a,b) => a+b,0), idle: ticks[3]+ticks[4] };
  if (previousCpu && cpu.total > previousCpu.total) {
    const percent = 100 * (1 - (cpu.idle - previousCpu.idle)/(cpu.total - previousCpu.total));
    if (percent > 85) highCpuSince ??= Date.now(); else highCpuSince = undefined;
  }
  previousCpu = cpu;
  if (lowMemory >= 3 || freeMiB < 25600 || usedPercent >= 85
      || highCpuSince && Date.now()-highCpuSince >= 60000 || deadline && Date.now() >= deadline)
    await stop('RESOURCE_OR_TIME_BUDGET');
}
async function init(command) {
  if (initialized) throw Error('ALREADY_INITIALIZED');
  initialized = true;
  await resourceCheck(true);
  const version = require('@playwright/test/package.json').version;
  if (version !== '1.61.1') throw Error('PINNED_PLAYWRIGHT_REQUIRED');
  const { chromium } = await import('@playwright/test');
  const config = await readFixtureFile(command.credential_file); origin = new URL(config.origin).origin;
  if (!['SESSION_REVOKE','AUTO_SESSION_REVOKE','AUTO_IP_BLOCK','GUEST'].includes(command.scenario)) throw Error('SCENARIO_INVALID');
  scenario=command.scenario;
  decoyPath=decoyRoutes[command.decoy_id ?? "ADMIN_BACKUP"];
  deadline = Date.now() + 600000;
  browser = await chromium.launch({ headless: false });
  browser.on('disconnected', () => { void stop('BROWSER_CLOSED'); });
  timer = setInterval(() => { resourceCheck().catch(() => stop('RESOURCE_UNKNOWN')); },5000);
  for (const label of command.scenario === 'GUEST' ? ['GUEST'] : ['A1','A2','B1']) {
    const context = await browser.newContext({ serviceWorkers: 'block', acceptDownloads: false });
    await context.route('**/*', async route => {
      const request = route.request();
      if (stopped || new URL(request.url()).origin !== origin
          || ['image','font','media'].includes(request.resourceType())) return route.abort();
      // All allowed network requests share one budget; queued work counts too.
      if (++requests > 120) { void stop('REQUEST_BUDGET'); return route.abort(); }
      const work = gate.then(async () => {
        while (!stopped && (active >= 2 || Date.now()-lastDispatch < 500)) await wait(50);
        if (stopped) return route.abort();
        active++; inFlight.add(request); lastDispatch = Date.now();
        await route.continue();
      });
      gate = work.catch(() => {}); await work;
    });
    const page = await context.newPage();
    const done = request => { if (inFlight.delete(request)) active = Math.max(0,active-1); };
    page.on('requestfinished',done); page.on('requestfailed',done);
    page.setDefaultTimeout(20000);
    const entry = await page.goto(origin + '/api/auth/csrf', {
      waitUntil: 'domcontentloaded', timeout: 20000
    });
    if (!entry?.ok()) throw Error('FIXTURE_ENTRY_FAILED');
    if (label !== 'GUEST') {
      const account = label === 'B1' ? config.B : config.A;
      // Create a real HTTP-only browser session without depending on storefront layout or assets.
      const loggedIn = await page.evaluate(async ({ username, password }) => {
        const opts = { credentials: 'same-origin', cache: 'no-store', redirect: 'error',
          signal: AbortSignal.timeout(12000) };
        const csrf = await fetch('/api/auth/csrf', opts);
        if (!csrf.ok) return false;
        const token = (await csrf.json()).token;
        if (typeof token !== 'string' || !token) return false;
        const login = await fetch('/api/auth/login', { ...opts, method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-XSRF-TOKEN': token },
          body: JSON.stringify({ username, password }) });
        await login.arrayBuffer();
        return login.ok;
      }, { username: account.username, password: account.password });
      if (!loggedIn) throw Error('FIXTURE_LOGIN_FAILED');
    }
    contexts.set(label,context); pages.set(label,page);
  }
  // Credentials stay only in this process; never emit or persist them.
  emit({type:'ready',contexts:[...contexts.keys()]});
}
async function perform(command) {
  if (!initialized || stopped || !pages.has(command.context)
      || !['BASELINE','DECOY','AFTER_RESPONSE'].includes(command.kind)
      || !/^[0-9a-f]{64}$/.test(command.nonce ?? '')) throw Error('COMMAND_INVALID');
  await resourceCheck(); if (stopped) return;
  // This bounded scenario exercises the owned request-rate rule using ordinary authenticated reads.
  const rateCheck = scenario === 'AUTO_IP_BLOCK' && command.kind === 'DECOY';
  const path = rateCheck || command.kind !== 'DECOY' ? '/api/demo/validation-probe' : decoyPath;
  let result;
  for (let attempt = 0; attempt < (rateCheck ? 60 : 1); attempt++) {
    if (stopped) return;
  const observed = await pages.get(command.context).evaluate(async ({path,nonce}) => {
    const response = await fetch(path,{ method:'GET',credentials:'same-origin',cache:'no-store',redirect:'error',
      headers:{'X-Flare-Validation-Challenge':nonce},signal:AbortSignal.timeout(12000) });
    // Drain the fixed small response so Chromium completes the request and releases its slot.
    // Neither response bodies nor cookies cross IPC.
    const reader=response.body?.getReader();let bytes=0;
    if(reader)while(true){const value=await reader.read();if(value.done)break;bytes+=value.value.byteLength;if(bytes>4096){await reader.cancel();throw Error('PROBE_RESPONSE_BUDGET');}}
    return {status:response.status,request_id:response.headers.get('x-request-id')};
  }, {path,nonce:attempt===0?command.nonce:""});
  result??=observed;
  if (rateCheck && observed.status !== 200) break;
  if (rateCheck && attempt < 59) await wait(550);
  }
  emit({type:'observed',context:command.context,kind:command.kind,status:result.status,
    request_id:/^[A-Za-z0-9_-]{1,64}$/.test(result.request_id??'') ? result.request_id : null});
}
try {
  for await (const command of readCommands(process.stdin)) {
    if (command.type === 'init') await init(command);
    else if (command.type === 'request') await perform(command);
    else if (command.type === 'stop') { await stop('OPERATOR_STOPPED'); break; }
    else throw Error('COMMAND_INVALID');
  }
} catch (error) {
  const known = ['FIXTURE_ENTRY_FAILED', 'FIXTURE_LOGIN_FAILED', 'COMMAND_INVALID', 'TARGET_NOT_ALLOWED'];
  await stop(known.includes(error?.message) ? error.message : 'RUNNER_FAILED');
  process.exitCode = 1;
}
finally { await stop('PARENT_DISCONNECTED'); }
