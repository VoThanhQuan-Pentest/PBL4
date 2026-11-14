#!/usr/bin/env python3
"""Disposable Collector→ES9.4.2 export/schema/privacy acceptance. No AWS or production secrets."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.request
import uuid
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('native_fixture',ROOT/'observability/scripts/verify-soc-rules-local.py')
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
IMAGE='otel/opentelemetry-collector-contrib:0.164.0@sha256:340c9ca6a36617084c6661bdc4f0fe92b7cda5a805d61673ec8db375fddc522b'

def run():
    subprocess.run(['python3',str(ROOT/'observability/scripts/soc-resource-guard.py'),'--profile','local-native-rules','--phase','startup'],check=True,stdout=subprocess.DEVNULL)
    output=ROOT/'observability/runtime/soc-demo-traces-local';output.mkdir(parents=True,exist_ok=True);output.chmod(0o700)
    name='soc-trace-fixture-'+uuid.uuid4().hex[:12]
    try:
        fixture.compose('up','-d','elasticsearch');es=fixture.port('elasticsearch',9200);fixture.wait_ready(es,'/_cluster/health')
        fixture.call(es,'/_index_template/flare-traces','PUT',json.loads((ROOT/'observability/elasticsearch/templates/flare-traces.json').read_text()))
        fixture.call(es,'/_data_stream/traces-flare.app-lab','PUT')
        key=fixture.call(es,'/_security/api_key','POST',{'name':'disposable-trace-writer','expiration':'2h','role_descriptors':{'writer':{'cluster':[],'indices':[{'names':['traces-flare.app-lab'],'privileges':['create_doc']}]}}})['encoded']
        with tempfile.TemporaryDirectory(prefix='trace-fixture-',dir=output) as directory:
            private=Path(directory);(private/'otel-writer.key').write_text(key);(private/'otel-writer.key').chmod(0o600)
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=fixture.invalid','-keyout',str(private/'fixture.key'),'-out',str(private/'elasticsearch-ca.crt')],check=True,capture_output=True)
            config=(ROOT/'observability/otel/collector.yml').read_text().replace('https://10.20.10.20:9200','http://elasticsearch:9200')
            (private/'collector.yml').write_text(config)
            subprocess.run(['docker','run','-d','--name',name,'--memory=256m','--cpus=0.5','--user','1000:1000','--network',fixture.PROJECT+'_default','-p','127.0.0.1::4318','-v',str(private)+':/run/flare-secrets:ro',IMAGE,'--config=/run/flare-secrets/collector.yml'],check=True,capture_output=True)
            port=subprocess.check_output(['docker','port',name,'4318/tcp'],text=True).strip();origin='http://'+port
            trace='1'*32;start=time.time_ns();resource_spans=[]
            for service,span,parent in [('flare-gateway','2'*16,None),('flare-backend','3'*16,'2'*16)]:
                attrs=[{'key':k,'value':{'stringValue':v}} for k,v in {'http.route':'demo_decoy','http.request.method':'GET','http.request.id':'fixture-request-123','http.url':'SECRET_SENTINEL','elasticsearch.index':'traces-wrong-lab'}.items()]
                attrs.append({'key':'http.response.status_code','value':{'intValue':'404'}})
                value={'traceId':trace,'spanId':span,'name':'GET demo_decoy','kind':2,'startTimeUnixNano':str(start),'endTimeUnixNano':str(start+10000000),'attributes':attrs,'events':[{'timeUnixNano':str(start),'name':'SECRET_SENTINEL'}]}
                if parent:value['parentSpanId']=parent
                resource_spans.append({'resource':{'attributes':[{'key':'service.name','value':{'stringValue':service}},{'key':'secret','value':{'stringValue':'SECRET_SENTINEL'}}]},'scopeSpans':[{'scope':{'name':'flare-manual'},'spans':[value]}]})
            payload=json.dumps({'resourceSpans':resource_spans}).encode()
            for attempt in range(20):
                try:
                    with urllib.request.urlopen(urllib.request.Request(origin+'/v1/traces',data=payload,headers={'Content-Type':'application/json'}),timeout=3) as response:assert response.status==200
                    break
                except OSError:
                    if attempt==19:raise
                    time.sleep(0.5)
            query={'size':10,'query':{'term':{'trace_id':trace}}}
            deadline=time.monotonic()+15;hits=[]
            while time.monotonic()<deadline:
                fixture.call(es,'/traces-flare.app-lab/_refresh','POST')
                hits=fixture.call(es,'/traces-flare.app-lab/_search','POST',query)['hits']['hits']
                if len(hits)==2:break
                time.sleep(0.5)
            assert len(hits)==2,'OTLP HTTP200 did not produce two searchable spans'
            assert 'SECRET_SENTINEL' not in json.dumps(hits)
            for hit in hits:
                doc=hit['_source'];assert hit['_id']==trace+'-'+doc['span_id'];assert doc['duration']==10000000
                assert doc['resource']['attributes']['service.name'] in ('flare-gateway','flare-backend')
                assert doc['attributes']['http.request.id']=='fixture-request-123'
            with urllib.request.urlopen(urllib.request.Request(origin+'/v1/traces',data=payload,headers={'Content-Type':'application/json'}),timeout=3) as response:assert response.status==200
            time.sleep(2);fixture.call(es,'/traces-flare.app-lab/_refresh','POST')
            assert fixture.call(es,'/traces-flare.app-lab/_count','POST',{'query':query['query']})['count']==2
            state=json.loads(subprocess.check_output(['docker','inspect','--format','{{json .State}}',name],text=True))
            assert state['Running'] and not state['OOMKilled']
            (output/'exported-span-golden.json').write_text(json.dumps([h['_source'] for h in hits],indent=2))
            (output/'acceptance.json').write_text(json.dumps({'passed':True,'elasticsearch':'9.4.2','collector_image':IMAGE,'searchable_spans':2,'duplicate_ids_deduplicated':True,'secret_attributes_and_events_removed':True,'writer_create_doc_only':True,'oom':False,'aws_changed':False},indent=2))
            print('Collector→ES schema/privacy acceptance passed: '+str(output))
    finally:
        subprocess.run(['docker','rm','-f',name],capture_output=True)
        fixture.compose('down','-v','--remove-orphans')
if __name__=='__main__':run()
