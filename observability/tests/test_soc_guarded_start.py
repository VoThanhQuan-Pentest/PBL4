import importlib.util
import json
import os
import re
import subprocess
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('startup',ROOT/'observability/scripts/soc-guarded-start.py')
startup=importlib.util.module_from_spec(spec);spec.loader.exec_module(startup)
class GuardedStartTest(unittest.TestCase):
    def profile(self):return json.loads((ROOT/'observability/resource-profiles/web-8.json').read_text())
    def service(self):return {'mem_limit':'1536m','restart':'no','logging':{'driver':'json-file','options':{'max-size':'10m','max-file':'3'}}}
    def test_only_bounded_known_services_can_start(self):
        services={name:{**self.service(),'mem_limit':f'{limit}m'} for name,limit in {**self.profile()['services'],**self.profile()['one_shots']}.items()}
        self.assertEqual([],startup.validate_compose(self.profile(),{'services':services}))
        for modify in [lambda s:s.update(mem_limit='8g'),lambda s:s.pop('mem_limit'),lambda s:s.update(restart='unless-stopped'),lambda s:s.pop('logging')]:
            service=self.service();modify(service)
            self.assertTrue(startup.validate_compose(self.profile(),{'services':{'app':service}}))
        self.assertTrue(startup.validate_compose(self.profile(),{'services':{'unbudgeted':self.service()}}))
        self.assertTrue(startup.validate_compose(self.profile(),{'services':{}}))
    def test_memory_units_are_bounded_and_not_executable(self):
        self.assertEqual(1610612736,startup.memory_bytes('1536m'))
        self.assertEqual(0,startup.memory_bytes('$(whoami)'))
        self.assertEqual(0,startup.memory_bytes(True))

    def test_resolved_release_overlays_have_valid_resource_envelopes(self):
        stacks = {
            'web-8': ['docker-compose.yml', 'observability/docker-compose.web-aws.yml',
                      'observability/docker-compose.rule-publisher-web.yml', 'observability/docker-compose.soc-v2.yml',
                      'observability/docker-compose.soc-demo.yml',
                      'observability/docker-compose.resource-safe-web.yml'],
            'monitor-8': ['observability/docker-compose.monitor.yml', 'observability/docker-compose.monitor-aws.yml',
                          'observability/docker-compose.rule-control.yml', 'observability/docker-compose.resource-safe-monitor-8.yml'],
            'monitor-16': ['observability/docker-compose.monitor.yml', 'observability/docker-compose.monitor-aws.yml',
                           'observability/docker-compose.rule-control.yml', 'observability/docker-compose.resource-safe-monitor.yml'],
        }
        for profile, files in stacks.items():
            env = {'PATH': os.environ['PATH'], 'HOME': os.environ['HOME']}
            for file in files:
                for key in re.findall(r'\$\{([A-Z_0-9]+):\?', (ROOT/file).read_text()):
                    env[key] = '/nonexistent/soc-config-fixture' if any(part in key for part in ('DIR', 'SECRETS')) else 'fixture-only'
            command = ['docker', 'compose', '--env-file', '/dev/null', '--project-directory', str(ROOT),
                       '--profile', 'observability']
            for file in files:
                command.extend(['-f', str(ROOT/file)])
            result = subprocess.run(command+['config', '--format', 'json'], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            config = json.loads(result.stdout)
            budget = json.loads((ROOT/'observability/resource-profiles'/f'{profile}.json').read_text())
            self.assertEqual(startup.validate_compose(budget, config), [], profile)
            if profile == 'web-8':
                self.assertEqual(config['services']['app']['group_add'], ['1000', '10001'])
