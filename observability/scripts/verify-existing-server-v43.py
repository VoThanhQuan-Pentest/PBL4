#!/usr/bin/env python3
"""Read-only SOC acceptance on the existing private TLS management listener."""
import http.cookiejar
import json
import os
from pathlib import Path
import socket
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

HOST = 'soc.flarefitness.site'
ORIGIN = 'https://' + HOST + ':8089'
PRIVATE = Path('/srv/flare/deploy/private')
OUTPUT = Path('/srv/flare/deploy/releases/soc-v43-20261113/acceptance.json')
original_lookup = socket.getaddrinfo


def local_lookup(host, port, *args, **kwargs):
    return original_lookup('127.0.0.1' if host == HOST else host, port, *args, **kwargs)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self):
        self.http = urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, method, path, body=None):
        headers = {'Content-Type': 'application/json'}
        if method != 'GET':
            headers['X-XSRF-TOKEN'] = self.call('GET', '/api/auth/csrf')['token']
        request = urllib.request.Request(ORIGIN + path, method=method, headers=headers,
            data=None if body is None else json.dumps(body).encode())
        with self.http.open(request, timeout=25) as response:
            data = response.read(2 * 1024 * 1024)
            return json.loads(data) if data else None

    def login(self, credentials):
        return self.call('POST', '/api/auth/login',
                         {key: credentials[key] for key in ('username', 'password')})


def main():
    os.umask(0o077)
    socket.getaddrinfo = local_lookup
    operators = json.loads((PRIVATE / 'operators.json').read_text())['accounts']
    checks = {}
    for name in ('admin', 'l1', 'l2'):
        client = Client()
        signed_in = client.login(operators[name])
        role = signed_in['user']['role']
        if name != 'admin':
            assert role == 'SOC', 'CANONICAL_SOC_ROLE'
        else:
            assert role != 'SOC', 'ADMIN_SEPARATE'
        capabilities = client.call('GET', '/api/siem/capabilities')
        assert set(capabilities['actions']) == {'CLAIM', 'UNCLAIM', 'CLOSE', 'REOPEN'}
        assert capabilities.get('can_revoke_customer_sessions', capabilities.get('canRevokeCustomerSessions')) is True
        status = client.call('GET', '/api/siem/status')
        assert status['enabled'] and status['elasticsearch_available'], 'ELASTICSEARCH_READER'
        for _ in range(12):
            if status.get('last_success_at') and not status.get('last_error'):
                break
            time.sleep(5)
            status = client.call('GET', '/api/siem/status')
        assert status.get('last_success_at') and not status.get('last_error'), 'ELK_ALERT_SYNC'
        client.call('GET', '/api/siem/incidents?size=1')
        client.call('GET', '/api/siem/auth-correlation/policy')
        protection = client.call('GET', '/api/siem/prevention/status')
        assert protection['gateway_state'] == 'APPLIED', 'GATEWAY_ACK'
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        logs = client.call('GET', '/api/siem/logs?from=' + (now - timedelta(minutes=30)).isoformat()
                           + '&to=' + (now + timedelta(minutes=1)).isoformat() + '&size=5')
        assert logs, 'RECENT_ELK_LOGS'
        try:
            client.call('GET', '/api/siem/postlogin-policy')
        except urllib.error.HTTPError as error:
            assert error.code == 404, 'AI_ENDPOINT_REMOVED'
            error.close()
        else:
            raise AssertionError('AI_ENDPOINT_REMAINS')
        client.call('POST', '/api/auth/logout', {})
        checks[name + '_canonical_access'] = True
    accounts = json.loads((PRIVATE / 'demo-customers-10.json').read_text())['accounts']
    customer = next(iter(accounts.values())) if isinstance(accounts, dict) else accounts[0]
    client = Client()
    client.login(customer)
    try:
        client.call('GET', '/api/siem/status')
    except urllib.error.HTTPError as error:
        assert error.code == 403, 'CUSTOMER_DENIED'
        error.close()
    else:
        raise AssertionError('CUSTOMER_ALLOWED')
    client.call('POST', '/api/auth/logout', {})
    checks['customer_denied'] = True
    checks['passed'] = True
    checks['observed_at'] = datetime.now(timezone.utc).isoformat()
    with OUTPUT.open('x') as output:
        json.dump(checks, output, indent=2)
    print(json.dumps(checks))


if __name__ == '__main__':
    try:
        main()
    except urllib.error.HTTPError as error:
        raise SystemExit('Acceptance HTTP ' + str(error.code) + '; private response omitted') from None
    except AssertionError as error:
        raise SystemExit('Acceptance check failed: ' + str(error)) from None
