#!/usr/bin/env python3
"""Disposable ELK 9.4.2 acceptance. Never uses AWS, existing projects, secret files or data volumes."""
import base64
import importlib.util
import json
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[2]
MONITOR8 = os.environ.get('SOC_RULE_LIVE_MONITOR8') == 'true'
PROJECT = 'soc-v2-test-' + uuid.uuid4().hex[:12]
COMPOSE = ['docker', 'compose', '-p', PROJECT, '-f', str(ROOT / 'observability/tests/fixtures/soc-rules-live.yml')]

def compose(*args):
    environment = dict(os.environ)
    for name in ('SOC_FIXTURE_ES_HEAP', 'SOC_FIXTURE_ES_LIMIT', 'SOC_FIXTURE_KIBANA_HEAP', 'SOC_FIXTURE_KIBANA_LIMIT'):
        environment.pop(name, None)
    if MONITOR8:
        environment.update(SOC_FIXTURE_ES_HEAP='-Xms1g -Xmx1g', SOC_FIXTURE_ES_LIMIT='2304m',
                           SOC_FIXTURE_KIBANA_HEAP='--max-old-space-size=1024',
                           SOC_FIXTURE_KIBANA_LIMIT='1536m')
    return subprocess.check_output(COMPOSE + list(args), env=environment, text=True, stderr=subprocess.STDOUT).strip()

def port(service, target):
    return 'http://' + compose('port', service, str(target))

def call(origin, path, method='GET', body=None, api_key=None):
    authorization = 'ApiKey ' + api_key if api_key else 'Basic ' + base64.b64encode(b'elastic:isolated-soc-v2-fixture-password').decode()
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(origin + path, data=data, method=method,
        headers={'Authorization': authorization, 'kbn-xsrf': 'isolated-fixture', 'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=65) as response: return json.load(response)
    except urllib.error.HTTPError as error:
        detail=error.read(2048).decode(errors='replace');error.close()
        raise RuntimeError(f'Isolated fixture request {method} {path} failed HTTP {error.code}: {detail}') from None

def wait_ready(origin, path):
    deadline=time.monotonic()+300
    while time.monotonic()<deadline:
        try:
            data=call(origin,path)
            if isinstance(data.get('status'),str) or data.get('status',{}).get('overall',{}).get('level')=='available': return
        except (OSError, KeyError, RuntimeError, urllib.error.HTTPError): pass
        time.sleep(2)
    raise RuntimeError('Isolated ELK readiness timed out')

def main():
    subprocess.run(['python3',str(ROOT/'observability/scripts/soc-resource-guard.py'),'--profile','local-native-rules','--phase','startup'],check=True,stdout=subprocess.DEVNULL)
    soak=os.environ.get('SOC_RULE_LIVE_SOAK','')=='true'
    output=ROOT/'observability/runtime'/('soc-demo-native-soak-'+PROJECT.removeprefix('soc-v2-test-') if soak else 'soc-demo-native-monitor8' if MONITOR8 else 'soc-demo-native-local')
    output.mkdir(parents=True,exist_ok=True)
    output.chmod(0o700)
    try:
        compose('up','-d','elasticsearch')
        es=port('elasticsearch',9200);wait_ready(es,'/_cluster/health')
        call(es,'/_security/user/kibana_system/_password','POST',{'password':'isolated-soc-v2-kibana-password'})
        compose('up','-d','kibana');kibana=port('kibana',5601);wait_ready(kibana,'/api/status')
        with tempfile.TemporaryDirectory(prefix='soc-v2-fixture-') as directory:
            private=Path(directory);(private/'monitor').mkdir(mode=0o700)
            password=private/'monitor/elasticsearch.password';password.write_text('isolated-soc-v2-fixture-password');password.chmod(0o600)
            env=dict(os.environ,KIBANA_URL=kibana,OBSERVABILITY_SECRETS_DIR=str(private),JAVA_TOOL_OPTIONS='-Xmx768m',FLARE_CONTROLLED_ACTION_TRIAL='true',SOC_RULE_LIVE_ELASTIC_ORIGIN=es,SOC_RULE_LIVE_ELASTIC_PASSWORD_FILE=str(password))
            subprocess.run(['bash',str(ROOT/'observability/scripts/setup-kibana.sh')],env=env,check=True,stdout=subprocess.DEVNULL)
            # A second bootstrap must preserve operator edits, including disabled rules.
            rule=call(kibana,'/s/flare-lab/api/detection_engine/rules?rule_id=flare-lab-high-request-rate')
            allowed=('rule_id','name','description','risk_score','severity','type','index','language','query','filters','from','interval','max_signals','tags','false_positives','references','threat','actions','enabled','threshold')
            changed={k:rule[k] for k in allowed if k in rule};changed['threshold']['value']=31;changed['enabled']=False
            call(kibana,'/s/flare-lab/api/detection_engine/rules','PUT',changed)
            subprocess.run(['bash',str(ROOT/'observability/scripts/setup-kibana.sh')],env=env,check=True,stdout=subprocess.DEVNULL)
            preserved=call(kibana,'/s/flare-lab/api/detection_engine/rules?rule_id=flare-lab-high-request-rate')
            assert preserved['threshold']['value']==31 and preserved['enabled'] is False
            call(es,'/_index_template/soc-rule-fixture','PUT',{'index_patterns':['logs-nginx.access-lab'],'priority':1000,'template':{}})
            call(es,'/logs-nginx.access-lab','PUT',{'mappings':{'properties':{'@timestamp':{'type':'date'},'source.ip':{'type':'ip'},'service.id':{'type':'text','fields':{'keyword':{'type':'keyword'}}},'http.response.status_code':{'type':'integer'}}}})
            security=json.loads((ROOT/'observability/elasticsearch/templates/flare-security.json').read_text())
            call(es,'/_index_template/flare-security-events','PUT',security)
            call(es,'/_data_stream/logs-flare.security-lab','PUT')
            prevention=json.loads((ROOT/'observability/elasticsearch/templates/flare-prevention.json').read_text())
            call(es,'/_index_template/flare-prevention-events','PUT',prevention)
            call(es,'/_data_stream/logs-flare.prevention-lab','PUT')
            features=call(kibana,'/api/features')
            (output/'kibana-feature-catalog.json').write_text(json.dumps([{'id':f['id'],'name':f['name']} for f in features],indent=2))
            spec=importlib.util.spec_from_file_location('publisher_scope',ROOT/'observability/scripts/provision-soc-rule-publisher.py')
            provision=importlib.util.module_from_spec(spec);spec.loader.exec_module(provision)
            scope=provision.descriptor('flare-lab')
            key=call(es,'/_security/api_key','POST',{'name':'isolated-soc-rule-acceptance','expiration':'2h','role_descriptors':{'soc_rules':scope}})['encoded']
            for origin,path in ((es,'/_security/role'),(kibana,'/api/detection_engine/rules/_find')):
                try: call(origin,path,api_key=key)
                except RuntimeError as denied: assert 'HTTP 403' in str(denied)
                else: raise AssertionError('Scoped key accessed an unrelated privilege or space')
            keyfile=private/'publisher.key';keyfile.write_text(key);keyfile.chmod(0o600)
            env.update(SOC_RULE_LIVE_ORIGIN=kibana,SOC_RULE_LIVE_KEY=str(keyfile),SIEM_SECURITY_EVENTS_OUTPUT_FILE=str(private/'security-events.ndjson'))
            if soak: env['SOC_RULE_LIVE_SOAK_OUTPUT']=str(output)
            selection=os.environ.get('SOC_RULE_LIVE_TEST_METHOD','')
            if soak and selection:raise ValueError('Soak requires the complete native acceptance suite')
            if selection not in ('','nativeCRSAlertCreatesOneVerifiedAutomaticIPBlock'):raise ValueError('Invalid fixture test selection')
            test='SocRuleLiveIntegrationTest'+('#'+selection if selection else '')
            with (output/'native-rule-tests.log').open('w') as log:
                process=subprocess.Popen(['mvn','-B','-q','-f',str(ROOT/'backend/pom.xml'),'-Dtest='+test,'test'],env=env,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
                try:
                    while process.poll() is None:
                        if soak:
                            available=int(next(line.split()[1] for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith('MemAvailable:')))*1024
                            if available<2*1024**3 or shutil.disk_usage(ROOT).free<30*1024**3:
                                raise RuntimeError('Soak resource reserve exhausted')
                            ids=compose('ps','-q').split()
                            if len(ids)!=2:raise RuntimeError('Isolated ELK inventory changed')
                            states=json.loads(subprocess.check_output(['docker','inspect',*ids],text=True))
                            if any(not row['State']['Running'] or row['State']['OOMKilled'] or row['RestartCount'] for row in states):
                                raise RuntimeError('Isolated ELK stopped, restarted or was OOM-killed')
                        try:process.wait(timeout=5)
                        except subprocess.TimeoutExpired:pass
                    if process.returncode:raise subprocess.CalledProcessError(process.returncode,process.args)
                finally:
                    if process.poll() is None:
                        import signal
                        os.killpg(process.pid,signal.SIGTERM)
                        try:process.wait(timeout=15)
                        except subprocess.TimeoutExpired:
                            os.killpg(process.pid,signal.SIGKILL);process.wait()
            if soak:
                receipt=json.loads((output/'automation-soak.json').read_text())
                if receipt.get('status')!='PASSED' or receipt.get('continuous_seconds',0)<3600:
                    raise RuntimeError('Complete one-hour automation evidence missing')
            for report in (ROOT/'backend/target/surefire-reports').glob('*SocRuleLiveIntegrationTest*'):
                shutil.copy2(report,output/report.name)
        (output/'native-rule-acceptance.json').write_text(json.dumps({'passed':True,'version':'9.4.2','bootstrap_preserves_operator_changes':True,'scoped_publisher_key':True,'owned_rule_count':13,'automatic_crs_ip_block':True,'automatic_decoy_session_revoke':not bool(selection),'preview_publish_restore':not bool(selection),'gateway_ack':'simulated private fixture acknowledgement','monitor8_es_kibana_limits':MONITOR8,'one_hour_automation_soak':soak,'private_outbox_export_checked':True,'project':PROJECT,'aws_changed':False},indent=2))
        print('Native ELK acceptance passed; evidence: '+str(output))
    finally:
        # Only this process-created random project and its test data are removed.
        try: (output/'elk.log').write_text(compose('logs','--no-color'))
        finally: compose('down','-v','--remove-orphans')
if __name__=='__main__':main()
