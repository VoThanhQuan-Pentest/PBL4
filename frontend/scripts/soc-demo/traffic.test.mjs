import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { test } from 'node:test';
import { cases, selectCases } from './traffic-catalog.mjs';
import { openBrowser, routes } from './traffic-browser.mjs';
import { runCase } from './traffic-workflows.mjs';

test('selected cases preserve catalog order, deduplicate and leave IP cases last', () => {
  assert.deepEqual(selectCases('V04-R,R13,1-2,R13.1').map(item => item.id),
    ['R02', 'R03', 'R13.1', 'R13.2', 'R13.3', 'V04-R']);
  const rules = new Set(selectCases('all').flatMap(item => item.rule?.rule_id ?? []));
  assert.equal(rules.size, 13);
  assert.equal(cases.filter(item => item.fixture).length, 11);
  assert.throws(() => selectCases('0,7'));
  assert.throws(() => selectCases('https://example.invalid/'));
});

test('headed fixture exercises three decoys and manual workflows with original cookies', {
  skip: process.env.FLARE_HEADED_FIXTURE !== '1', timeout: 90000
}, async () => {
  const accounts = { A: { username: 'fixture-a', password: 'SECRET_A' },
    B: { username: 'fixture-b', password: 'SECRET_B' } };
  const csrf = 'SECRET_CSRF';
  const decoyPaths = cases.filter(item => item.decoy).map(item => routes[item.decoy]);
  const sessions = new Map();
  const allSent = [];
  let blocked = false, locked = false, source, override, clearCookie = false;
  let browser;

  const server = createServer(async (req, res) => {
    const id = req.headers.cookie?.match(/access_token=(SECRET_[a-z0-9-]+)/)?.[1];
    const session = sessions.get(id);
    allSent.push({ path: req.url, id });
    res.setHeader('X-Request-ID', 'request-' + allSent.length);
    res.setHeader('Cache-Control', 'no-store');
    const send = (status, body = '') => { res.writeHead(status); res.end(body); };
    if (override && req.url === routes.health) return override(res);
    if (blocked) return send(403);
    if (req.url === routes.health) return send(200);
    if (req.url === routes.csrf) return send(200, JSON.stringify({ token: csrf }));
    if (req.url === routes.login) {
      if (req.method !== 'POST' || req.headers['x-xsrf-token'] !== csrf) return send(400);
      let body = '';
      for await (const part of req) body += part;
      const account = Object.values(accounts).find(value => JSON.stringify(value) === body);
      if (!account || locked && account === accounts.A) return send(401);
      const token = 'SECRET_' + randomUUID();
      sessions.set(token, { account, revoked: false });
      res.setHeader('Set-Cookie', 'access_token=' + token + ';HttpOnly;SameSite=Strict;Path=/');
      return send(200, 'SECRET_RESPONSE');
    }
    if (decoyPaths.includes(req.url)) {
      source = id;
      return send(404, 'SECRET_DECOY');
    }
    if (!session || session.revoked) return send(401);
    if (req.url === routes.logout) { session.revoked = true; return send(204); }
    if (req.url === routes.me) return send(200, JSON.stringify({ role: 'CUSTOMER', email: 'SECRET_EMAIL' }));
    if (req.url === routes.probe) {
      if (clearCookie) res.setHeader('Set-Cookie', 'access_token=;Max-Age=0;HttpOnly;Path=/');
      return send(200);
    }
    return send(404);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const controller = new AbortController();
  const events = [];
  try {
    browser = await openBrowser({ origin: 'http://127.0.0.1:' + server.address().port,
      signal: controller.signal, record: event => events.push(event), spacing: 0, loginSpacing: 0 });
    for (const item of cases.filter(item => !item.fixture)) {
      const begin = allSent.length;
      let phase = 0;
      browser.budget(item.budget);
      await runCase({ item, browser, accounts, signal: controller.signal, pause: async () => {},
        checkpoint: async (_label, verify) => {
          if (!verify) return true;
          if (phase++ === 0) {
            assert.ok(sessions.has(source));
            if (['ttl', 'release'].includes(item.workflow)) blocked = true;
            else if (item.workflow === 'one') sessions.get(source).revoked = true;
            else for (const session of sessions.values()) {
              if (session.account === accounts.A) session.revoked = true;
            }
            if (item.workflow === 'lock') locked = true;
          } else {
            locked = false;
            blocked = false;
          }
          return verify();
        } });
      if (item.id.startsWith('R13.')) {
        assert.deepEqual(allSent.slice(begin), [{ path: routes[item.decoy], id: undefined }]);
      } else if (item.id === 'R01') {
        assert.equal(allSent.slice(begin).filter(row => row.path === routes.probe).length, 61);
      } else {
        const probes = allSent.slice(begin).filter(row => row.path === routes.probe);
        assert.equal(new Set(probes.slice(0, 3).map(row => row.id)).size, 3);
        for (let i = 3; i < probes.length; i++) assert.equal(probes[i].id, probes[i % 3].id);
      }
      await browser.reset(false);
    }
    assert.doesNotMatch(JSON.stringify(events), /SECRET_/);
    assert.ok(allSent.every(row => Object.values(routes).includes(row.path)));

    browser.budget(6);
    assert.equal(await browser.login('A1', accounts.A), 200);
    clearCookie = true;
    await assert.rejects(browser.request('A1', 'probe'), /ORIGINAL_COOKIE_MISSING/);
    await browser.reset(false);

    browser.budget(1);
    override = res => { res.writeHead(302, { Location: 'https://example.invalid/' }); res.end(); };
    await assert.rejects(browser.request('GUEST', 'health'), /HTTP_UNAVAILABLE/);
    await assert.rejects(browser.request('GUEST', 'health'), /REQUEST_BUDGET/);
    controller.abort(Error('OPERATOR_STOPPED'));
    browser.budget(1);
    await assert.rejects(browser.request('GUEST', 'health'), /OPERATOR_STOPPED/);
  } finally {
    await browser?.close();
    await new Promise(resolve => server.close(resolve));
  }
});
