from pathlib import Path
import json,hashlib,subprocess,shutil,copy
root=Path('/srv/flare/deploy');src=root/'runtime/model-v1';dst=root/'runtime-portable/model-v1'
if dst.exists():raise SystemExit('Portable publication exists; inspect receipt before rerun')
verifier=subprocess.check_output(['sudo','docker','run','--rm','--network','none','--read-only','-e','PYTHONDONTWRITEBYTECODE=1','flare/postlogin-worker:aws-portable-r1','python','-c','from app.postlogin_semantic import verifier_sha256;print(verifier_sha256())'],text=True).strip()
assert len(verifier)==64
shutil.copytree(src,dst)
manifest=json.loads((src/'manifest.json').read_text());state=json.loads((src/'model-state.json').read_text());new_state=copy.deepcopy(state);new_state['verifier_sha256']=verifier
assert {k:v for k,v in new_state.items() if k!='verifier_sha256'}=={k:v for k,v in state.items() if k!='verifier_sha256'}
raw=(json.dumps(new_state,ensure_ascii=False,sort_keys=True,separators=(',',':'))+'\n').encode();(dst/'model-state.json').write_bytes(raw)
new_manifest=copy.deepcopy(manifest);new_manifest['verifier_sha256']=verifier;new_manifest['state_sha256']=hashlib.sha256(raw).hexdigest()
(dst/'manifest.json').write_text(json.dumps(new_manifest,ensure_ascii=False,sort_keys=True,separators=(',',':'))+'\n')
assert (dst/'calibration.json').read_bytes()==(src/'calibration.json').read_bytes()
assert new_manifest['thresholds']==manifest['thresholds']
for p in [dst.parent,dst]:p.chmod(0o750)
for p in dst.iterdir():p.chmod(0o640)
sha=hashlib.sha256((dst/'manifest.json').read_bytes()).hexdigest()
receipt={'original_manifest_sha256':hashlib.sha256((src/'manifest.json').read_bytes()).hexdigest(),'portable_manifest_sha256':sha,'original_state_sha256':manifest['state_sha256'],'portable_state_sha256':new_manifest['state_sha256'],'changed_state_fields':['verifier_sha256'],'changed_manifest_fields':['verifier_sha256','state_sha256'],'learned_state_equal':True,'calibration_bytes_equal':True,'thresholds_equal':True,'original_publication_preserved':True,'auth_shadow':'Original bundle preserved; disabled pending admission binding for new baseline publication','training_performed':False}
(root/'portable-model-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
subprocess.run(['sudo','docker','run','--rm','--network','none','--read-only','--group-add','1000','-e','PYTHONDONTWRITEBYTECODE=1','-e','UEBA_POSTLOGIN_MODEL_DIR=/run/model','-e','UEBA_POSTLOGIN_MANIFEST_SHA256='+sha,'-v',str(dst)+':/run/model:ro','flare/postlogin-worker:aws-portable-r1','python','-c','from app.postlogin_serving import configured_model;m=configured_model();m.verify_identity();print("Portable model: identity and restoration verified")'],check=True)
p=root/'server.env';lines=p.read_text().splitlines();updates={'FLARE_POSTLOGIN_WORKER_IMAGE':'flare/postlogin-worker:aws-portable-r1','FLARE_POSTLOGIN_RUNTIME_DIR':str(dst.parent),'FLARE_POSTLOGIN_MANIFEST_SHA256':sha};lines=[k+'='+updates[k] if (k:=l.split('=',1)[0]) in updates else l for l in lines];p.write_text('\n'.join(lines)+'\n')
p=root/'server.override.yml';s=p.read_text().replace('UEBA_AUTH_SHADOW_MODEL_DIR: /run/auth-shadow','UEBA_AUTH_SHADOW_MODEL_DIR: ""').replace('UEBA_AUTH_SHADOW_MANIFEST_SHA256: e63df6cac025deee2b7a474b02a073ae1f8bc8213d931498d7f530cdf615f600','UEBA_AUTH_SHADOW_MANIFEST_SHA256: ""');p.write_text(s)
print('Portable publication ready; original model artifacts untouched')
