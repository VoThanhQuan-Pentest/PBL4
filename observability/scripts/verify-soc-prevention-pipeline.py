#!/usr/bin/env python3
"""Run the real Logstash filter offline with disposable inputs, no credentials or network."""
import datetime,hashlib,json,os,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
IMAGE='docker.elastic.co/logstash/logstash:9.4.2@sha256:a0664a36744b4767b8648d24d1fa676f92349f24b69302879fcd7da0798b42fd'
def main():
    subprocess.run(['python3',str(ROOT/'observability/scripts/soc-resource-guard.py'),'--profile','local-build','--phase','startup'],check=True,stdout=subprocess.DEVNULL)
    monitor8=os.environ.get('SOC_PIPELINE_MONITOR8')=='true'
    output=ROOT/'observability/runtime'/('monitor8-local' if monitor8 else 'automation-local');output.mkdir(parents=True,exist_ok=True)
    source=(ROOT/'observability/logstash/pipeline/nginx.conf').read_text()
    filter=source[source.index('filter {'):source.index('\noutput {')]
    base={'event':{'dataset':'flare.prevention'},'id':'1'*32,'trace_id':'2'*32,'ip_address':'127.0.0.1','event_type':'CRS_SUMMARY','action':'OBSERVE','count':1,'policy_version':1,'occurred_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'provenance':'LIVE_GATEWAY','observer':'gateway','crs':{'rule_ids':[942100],'families':['SQLI'],'anomaly_score':5,'complete':True,'engine':'coraza-3.8.1/crs-4.25.0'}}
    cases=[]
    def add(**changes):
        value=json.loads(json.dumps(base));value.update(changes);value['id']=format(len(cases)+1,'032x');cases.append(value)
    add();add(provenance='UNVERIFIED');add(action='DENY')
    oversized=json.loads(json.dumps(base['crs']));oversized['rule_ids']=[942100]*17;add(crs=oversized)
    secret=json.loads(json.dumps(base['crs']));secret['matched_data']='SECRET_PIPELINE_SENTINEL';add(crs=secret,event={'dataset':'flare.prevention','original':'SECRET_PIPELINE_SENTINEL'})
    add(event_type='IP_BLOCK',action='DENY',validation_challenge_hash='a'*64,crs=None)
    with tempfile.TemporaryDirectory(prefix='pipeline-fixture-',dir=output) as temporary:
        path=Path(temporary);path.chmod(0o755)
        (path/'pipeline.conf').write_text('input { stdin { codec => json_lines } }\n'+filter+'\noutput { stdout { codec => json_lines } }\n')
        command=['docker','run','--rm','-i','--network','none','--memory=1024m' if monitor8 else '--memory=1536m','--cpus=1','-e','LS_JAVA_OPTS=-Xms384m -Xmx384m -XX:MaxDirectMemorySize=128m' if monitor8 else 'LS_JAVA_OPTS=-Xms256m -Xmx512m','-e','XPACK_MONITORING_ENABLED=false','-e','XPACK_GEOIP_DOWNLOADER_ENABLED=false','-e','API_ENABLED=false','-v',str(path)+':/fixture:ro',IMAGE,'-f','/fixture/pipeline.conf','--pipeline.workers','1','--pipeline.batch.size','64' if monitor8 else '8']
        result=subprocess.run(command,input=''.join(json.dumps(c)+'\n' for c in cases),text=True,capture_output=True,timeout=180)
        (output/'logstash-pipeline.log').write_text(result.stdout+result.stderr)
        if result.returncode:raise RuntimeError('Offline Logstash fixture failed; inspect private runtime log')
        docs=[]
        for line in result.stdout.splitlines():
            try:value=json.loads(line)
            except ValueError:continue
            if isinstance(value,dict) and value.get('event',{}).get('dataset')=='flare.prevention':docs.append(value)
        assert len(docs)==6,len(docs)
        indexed={d['event']['id']:d for d in docs if d.get('event',{}).get('id')}
        good=indexed['0'*31+'1'];assert good['flare']['prevention']['crs']['anomaly_score']==5
        assert good['service']['id']=='flare-web' and good['http']['request']['id']=='2'*32
        failures=[d for d in docs if 'prevention_parse_failure' in d.get('tags',[])];assert len(failures)==4,len(failures)
        assert 'SECRET_PIPELINE_SENTINEL' not in json.dumps(docs)
        denied=indexed['0'*31+'6'];assert denied['flare']['prevention']['validation_challenge_hash']=='a'*64
        assert all('crs' not in d and 'provenance' not in d and 'message' not in d for d in docs)
    receipt={'passed':True,'cases':6,'invalid_quarantined':4,'source_filter_sha256':hashlib.sha256(filter.encode()).hexdigest(),'image':IMAGE,'aws_changed':False}
    (output/'pipeline-acceptance.json').write_text(json.dumps(receipt,indent=2)+'\n');print(json.dumps(receipt))
if __name__=='__main__':main()
