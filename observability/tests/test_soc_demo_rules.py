import json
from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[2]
class SocDemoRulesTest(unittest.TestCase):
    def test_owned_manifest_and_deployment_resources_match(self):
        backend = ROOT/'backend/src/main/resources/soc/demo-rules.ndjson'
        deployment = ROOT/'observability/kibana/detection_rules.ndjson'
        self.assertEqual(backend.read_bytes(), deployment.read_bytes())
        rules = [json.loads(row) for row in backend.read_text().splitlines() if row.strip()]
        ids = json.loads((backend.parent/'owned-rule-ids.json').read_text())
        self.assertEqual(ids, [rule['rule_id'] for rule in rules])
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(ids),13)
        decoy = next(r for r in rules if r['rule_id'] == 'flare-lab-decoy-access')
        self.assertEqual(decoy['type'], 'query')
        self.assertEqual(decoy['index'], ['logs-flare.security-lab'])
        self.assertEqual(decoy['actions'], [])
        self.assertEqual(decoy['interval'], '1m')
        self.assertEqual(decoy['from'], 'now-2m')
        mapping = json.loads((ROOT/'observability/elasticsearch/templates/flare-security.json').read_text())['template']['mappings']['properties']
        self.assertEqual(mapping['service']['properties']['id']['type'], 'keyword')
        self.assertEqual(mapping['flare']['properties']['identity']['properties']['source_session_id']['type'], 'keyword')

    def test_crs_and_auth_rules_use_authoritative_datasets(self):
        rules={r['rule_id']:r for r in map(json.loads,(ROOT/'observability/kibana/detection_rules.ndjson').read_text().splitlines())}
        for family in ('sqli','xss','traversal'):
            rule=rules['flare-lab-crs-'+family]
            self.assertEqual(rule['index'],['logs-flare.prevention-lab'])
            self.assertIn('CRS_SUMMARY',rule['query'])
            self.assertIn('anomaly_score >= 5',rule['query'])
        for id in ('auth-bruteforce','auth-spraying','auth-distributed'):
            rule=rules['flare-lab-'+id]
            self.assertEqual(rule['index'],['logs-flare.security-lab'])
            self.assertIn('event.outcome: FAILURE',rule['query'])
            self.assertNotIn('429',rule['query'])
        self.assertEqual(rules['flare-lab-web-scan-404']['threshold']['cardinality'],[{'field':'url.path','value':4}])
        self.assertNotIn('flare-lab-high-web-heuristic',rules)
