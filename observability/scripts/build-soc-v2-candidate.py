#!/usr/bin/env python3
"""Package verified local artifacts and receipts. Does not connect to AWS or claim cloud readiness."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[2]
def git(*args):return subprocess.check_output(['git',*args],cwd=ROOT,text=True).strip()
def sha(path):
    digest=hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda:stream.read(1024*1024),b''):digest.update(chunk)
    return digest.hexdigest()
def reports(folder):
    result={key:0 for key in ('tests','failures','errors','skipped')}
    for path in folder.glob('TEST-*.xml'):
        suite=ET.parse(path).getroot()
        for key in result:result[key]+=int(suite.get(key,'0'))
    if result['tests']==0 or result['failures'] or result['errors']:raise RuntimeError('Missing or failed local test receipt')
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--desktop-archive',required=True,type=Path);args=parser.parse_args()
    if git('status','--porcelain'):raise RuntimeError('Commit and review the candidate source before packaging')
    revision=git('rev-parse','HEAD');dest=ROOT/'observability/runtime/releases'/('soc-desktop-v2-'+revision[:12])
    backend=ROOT/'backend/target/backend-0.0.1-SNAPSHOT.jar'
    native=ROOT/'observability/runtime/soc-desktop-v2-local/native-rule-acceptance.json'
    receipt=json.loads(native.read_text())
    if not receipt.get('passed') or not receipt.get('scoped_publisher_key'):raise RuntimeError('Scoped native ELK acceptance required')
    report_dirs={'backend':ROOT/'backend/target/surefire-reports','desktop-client':args.desktop_archive.parent/'test-reports'}
    test_counts={folder:reports(path) for folder,path in report_dirs.items()}
    if not backend.is_file() or not args.desktop_archive.is_file():raise RuntimeError('Missing built artifacts')
    dest.mkdir(parents=True,exist_ok=False)
    artifacts={}
    for source,name in ((backend,'backend.jar'),(args.desktop_archive,'FlareSecurityMonitor-linux.tar.gz'),(native,'native-rule-acceptance.json')):
        shutil.copy2(source,dest/name);artifacts[name]=sha(dest/name)
    with (dest/'source.tar.gz').open('wb') as output:subprocess.run(['git','archive','--format=tar.gz','HEAD'],cwd=ROOT,stdout=output,check=True)
    artifacts['source.tar.gz']=sha(dest/'source.tar.gz')
    for folder,path in report_dirs.items():shutil.copytree(path,dest/(folder+'-test-reports'))
    shutil.copytree(native.parent,dest/'local-verification')
    screenshots=ROOT/'desktop-client/target/v2-visual'
    if screenshots.is_dir():shutil.copytree(screenshots,dest/'screenshots')
    shutil.copy2(ROOT/'docs/upgrade/soc-desktop-v2.md',dest/'rollout.md')
    manifest={'release':'soc-desktop-v2','source_commit':revision,'baseline_commit':'e728739','schema_from':44,'schema_to':48,
        'state':'LOCAL_CANDIDATE','cloud_ready':False,'ec2_started':False,'artifacts_sha256':artifacts,'test_counts':test_counts,
        'defaults':{'session_observation':False,'new_single_session_response':False,'rule_publisher':False},
        'rollback_binary_floor_after_single_revoke':'soc-desktop-v2-session-enforcement',
        'pending_cloud_gates':['resolve_live_runtime_and_backup_restore','private_mtls_and_scoped_key','real_browser_and_javafx_acceptance','60_minute_soak','permission_to_deploy']}
    (dest/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(dest)
if __name__=='__main__':main()
