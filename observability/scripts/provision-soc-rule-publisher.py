#!/usr/bin/env python3
"""Provision a NEW scoped publisher key. Run on Monitor only during an approved rollout; never prints credentials."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import urllib.request
import urllib.error


def descriptor(space):
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', space):
        raise ValueError('Invalid Kibana space')
    return {'cluster': [], 'indices': [
        {'names': ['logs-nginx.access-lab', 'logs-flare.security-lab', 'logs-flare.prevention-lab'], 'privileges': ['read', 'view_index_metadata']},
        {'names': [f'.alerts-security.alerts-{space}', f'.internal.alerts-security.alerts-{space}-*', f'.lists-{space}', f'.items-{space}'],
         'privileges': ['manage', 'write', 'read', 'view_index_metadata']},
        {'names': [f'.preview.alerts-security.alerts-{space}', f'.internal.preview.alerts-security.alerts-{space}-*'], 'privileges': ['read']}],
        'applications': [{'application': 'kibana-.kibana',
            'privileges': ['feature_securitySolutionRulesV4.all', 'feature_securitySolutionAlertsV1.all'],
            'resources': ['space:' + space]}]}


def request(origin, path, authorization, context, method='GET', body=None):
    headers={'Authorization':authorization,'kbn-xsrf':'soc-publisher-provision','Content-Type':'application/json'}
    req=urllib.request.Request(origin+path,headers=headers,method=method,data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(req,context=context,timeout=20) as response:return json.load(response)
    except urllib.error.HTTPError as error:
        code=error.code;error.close();raise RuntimeError(f'Scoped publisher provisioning HTTP {code}') from None


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--secrets-root',type=Path,required=True)
    parser.add_argument('--space',default='flare-lab')
    parser.add_argument('--elasticsearch-origin',default='https://10.20.10.20:9200')
    parser.add_argument('--kibana-origin',default='http://127.0.0.1:5601')
    args=parser.parse_args();scope=descriptor(args.space)
    if args.elasticsearch_origin not in ('https://127.0.0.1:9200','https://10.20.10.20:9200') or args.kibana_origin!='http://127.0.0.1:5601':
        raise ValueError('Provisioning accepts only the resolved private Monitor endpoints')
    root=args.secrets_root
    if not root.is_absolute() or root.is_symlink():raise ValueError('Private absolute secrets root required')
    password=root/'monitor/elasticsearch.password';ca=root/'monitor/ca.crt';dest=root/'web/rule-control/publisher.key'
    if password.is_symlink() or password.stat().st_size>4096 or not dest.parent.is_dir() or dest.parent.is_symlink() or dest.exists() or dest.is_symlink():
        raise ValueError('Missing private input or destination already exists; refusing overwrite')
    if password.stat().st_uid!=os.getuid() or password.stat().st_mode & 0o007:raise ValueError('Unprotected operator credential')
    basic='Basic '+base64.b64encode(('elastic:'+password.read_text().strip()).encode()).decode()
    tls=ssl.create_default_context(cafile=str(ca))
    features=request(args.kibana_origin,'/api/features',basic,None)
    ids={feature['id'] for feature in features}
    if not {'securitySolutionRulesV4','securitySolutionAlertsV1'}<=ids:raise RuntimeError('Expected ELK 9.4 rule privileges not available; review before provisioning')
    created=request(args.elasticsearch_origin,'/_security/api_key',basic,tls,'POST',{'name':'flare-soc-rule-publisher','expiration':'180d','role_descriptors':{'soc_rules':scope}})
    written=False
    try:
        request(args.kibana_origin,f'/s/{args.space}/api/detection_engine/rules?rule_id=flare-lab-high-request-rate','ApiKey '+created['encoded'],None)
        fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as output:output.write(created['encoded']+'\n')
        written=True
        receipt={'key_id':created['id'],'expiration':created.get('expiration'),'space':args.space,'descriptor_sha256':hashlib.sha256(json.dumps(scope,sort_keys=True).encode()).hexdigest()}
        receipt_path=dest.with_name('publisher-receipt.json')
        with os.fdopen(os.open(receipt_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as output:json.dump(receipt,output,indent=2)
        print('New scoped publisher key saved privately. Native preview and publish/readback must pass before enabling it.')
    except Exception:
        request(args.elasticsearch_origin,'/_security/api_key',basic,tls,'DELETE',{'ids':[created['id']]})
        if written:dest.unlink()
        raise
if __name__=='__main__':main()
