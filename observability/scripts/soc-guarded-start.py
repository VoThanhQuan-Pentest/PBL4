#!/usr/bin/env python3
"""Check the resolved release wrapper and host envelope; --apply is an explicit deployment action.
Never starts AWS, creates swap, edits secrets, prunes Docker, removes queues or changes instance size.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('soc_resource_guard',Path(__file__).with_name('soc-resource-guard.py'))
guard=importlib.util.module_from_spec(spec);spec.loader.exec_module(guard)


def memory_bytes(value):
    if isinstance(value,int) and not isinstance(value,bool):return value
    if isinstance(value,str):
        match=re.fullmatch(r'(\d+)([kmg]?)b?',value.lower())
        if match:return int(match[1])*{'':1,'k':1024,'m':1024**2,'g':1024**3}[match[2]]
    return 0


def validate_compose(profile,config):
    expected={**profile['services'],**profile.get('one_shots',{})}
    services=config.get('services',{});reasons=[]
    if not isinstance(services,dict) or not services:return ['COMPOSE_SERVICES_UNKNOWN']
    if not set(profile.get('required_services',[])).issubset(services):reasons.append('REQUIRED_SERVICE_MISSING')
    for name,service in services.items():
        if name not in expected:reasons.append('UNBUDGETED_SERVICE:'+name);continue
        cap=memory_bytes(service.get('mem_limit'))
        if cap<=0 or cap>expected[name]*guard.MIB:reasons.append('SERVICE_MEMORY_LIMIT_INVALID:'+name)
        if service.get('restart','no')!='no':reasons.append('UNGUARDED_RESTART:'+name)
        log=service.get('logging',{});options=log.get('options',{})
        if log.get('driver')!='json-file' or options.get('max-size')!='10m' or str(options.get('max-file'))!='3':
            reasons.append('UNBOUNDED_DOCKER_LOG:'+name)
    # Optional services still consume reserved budget, and cannot hide an unknown service.
    return reasons


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile',required=True,choices=('web-8','monitor-8','monitor-16'))
    parser.add_argument('--wrapper',required=True,type=Path,help='Previously inspected absolute release Compose wrapper')
    parser.add_argument('--elastic-path',type=Path,default=Path('/srv/elastic'))
    parser.add_argument('--log-path',type=Path,action='append',default=[])
    parser.add_argument('--apply',action='store_true',help='Start the inspected resolved Compose project only after all checks pass')
    args=parser.parse_args();profile=json.loads((ROOT/'observability/resource-profiles'/f'{args.profile}.json').read_text())
    try:
        path=args.wrapper
        if not path.is_absolute() or not path.is_file() or path.is_symlink() or not os.access(path,os.X_OK):raise ValueError()
        metadata=path.stat()
        if metadata.st_uid not in (0,os.getuid()) or metadata.st_mode & 0o022:raise ValueError()
        # Configuration can contain credentials; keep it in memory and never print stdout/stderr.
        result=subprocess.run([str(path),'config','--format','json'],capture_output=True,check=True,timeout=30)
        if len(result.stdout)>2*1024*1024:raise ValueError()
        reasons=validate_compose(profile,json.loads(result.stdout))
        sample_args=argparse.Namespace(state=None,container=[],log_path=args.log_path,elastic_path=args.elastic_path,phase='startup',profile=args.profile)
        readiness=guard.probe(profile,sample_args)
        reasons.extend(readiness['reasons'])
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
        reasons=['STARTUP_CONFIGURATION_UNKNOWN']
    print(json.dumps({'can_start':not reasons,'state':'BLOCKED' if reasons else 'READY','reasons':reasons,'applied':False}),flush=True)
    if reasons:raise SystemExit(3)
    if args.apply:
        subprocess.run([str(args.wrapper),'up','-d'],check=True,timeout=600)
        print(json.dumps({'applied':True,'profile':args.profile}))

if __name__=='__main__':main()
