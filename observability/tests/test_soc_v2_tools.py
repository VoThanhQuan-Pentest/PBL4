import json
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import ssl
import time
import urllib.request
import urllib.error
import uuid
import unittest
ROOT=Path(__file__).resolve().parents[2]
class SocV2ToolsTest(unittest.TestCase):
    def test_publisher_scope_has_no_cluster_or_cross_space_privileges(self):
        spec=importlib.util.spec_from_file_location('publisher_scope',ROOT/'observability/scripts/provision-soc-rule-publisher.py')
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        scope=module.descriptor('flare-lab')
        self.assertEqual(scope['cluster'],[])
        self.assertEqual(scope['applications'][0]['resources'],['space:flare-lab'])
        self.assertEqual(scope['indices'][0]['names'],['logs-nginx.access-lab','logs-flare.security-lab','logs-flare.prevention-lab'])
        self.assertNotIn('write',scope['indices'][0]['privileges'])
        self.assertNotIn('all',scope['applications'][0]['privileges'])
        with self.assertRaises(ValueError):module.descriptor('../default')

    def test_connection_diagnostic_never_starts_ec2_or_logs_in_and_validates_configuration(self):
        helper=ROOT/'desktop-client/scripts/connection/flare-soc-connection'
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);calls=root/'calls'
            for name,body in {'curl':'exit 1','aws':'echo "$*" >> "$CALLS"; echo "Token expired; aws login required" >&2; exit 1','systemctl':'echo "$*" >> "$CALLS"; exit 9'}.items():
                script=root/name;script.write_text('#!/bin/sh\n'+body+'\n');script.chmod(0o700)
            env=dict(os.environ,PATH=str(root)+':'+os.environ['PATH'],CALLS=str(calls))
            result=subprocess.run(['bash',str(helper),'--connect'],env=env,capture_output=True,text=True)
            self.assertEqual(result.stdout.strip(),'AWS_AUTH_EXPIRED');self.assertNotEqual(result.returncode,0)
            observed=calls.read_text();self.assertIn('sts get-caller-identity',observed);self.assertNotIn('ec2',observed);self.assertNotIn('start',observed);self.assertNotIn('aws login',observed)
            calls.unlink();env['FLARE_SOC_AWS_PROFILE']='unsafe;echo'
            result=subprocess.run(['bash',str(helper)],env=env,capture_output=True,text=True)
            self.assertEqual(result.stdout.strip(),'CONFIGURATION_ERROR');self.assertFalse(calls.exists())
    def test_new_tls_material_has_server_and_client_purposes_and_never_overwrites(self):
        script=ROOT/'observability/scripts/bootstrap-rule-control-tls.sh'
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);monitor=root/'monitor';monitor.mkdir()
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-subj','/CN=isolated-fixture-ca','-keyout',str(monitor/'ca.key'),'-out',str(monitor/'ca.crt')],check=True,capture_output=True)
            original=(monitor/'ca.key').read_bytes()
            subprocess.run(['bash',str(script),str(root)],check=True,capture_output=True)
            self.assertEqual((monitor/'ca.key').read_bytes(),original)
            cert=monitor/'rule-control/server.crt'
            verify=subprocess.run(['openssl','x509','-in',str(cert),'-noout','-ext','subjectAltName'],capture_output=True,text=True,check=True)
            self.assertIn('IP Address:10.20.10.20',verify.stdout)
            subprocess.run(['openssl','verify','-purpose','sslserver','-CAfile',str(monitor/'ca.crt'),str(cert)],check=True,capture_output=True)
            client=root/'web/rule-control'
            subprocess.run(['openssl','pkcs12','-in',str(client/'client.p12'),'-passin','file:'+str(client/'client.password'),'-noout'],check=True,capture_output=True)
            self.assertEqual((client/'client.password').stat().st_mode & 0o777,0o600)
            result=subprocess.run(['bash',str(script),str(root)],capture_output=True)
            self.assertNotEqual(result.returncode,0);self.assertEqual((monitor/'ca.key').read_bytes(),original)
    def test_private_nginx_listener_requires_client_certificate_and_limits_routes_and_methods(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);monitor=root/'monitor';monitor.mkdir()
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-subj','/CN=isolated-proxy-ca','-keyout',str(monitor/'ca.key'),'-out',str(monitor/'ca.crt')],check=True,capture_output=True)
            subprocess.run(['bash',str(ROOT/'observability/scripts/bootstrap-rule-control-tls.sh'),str(root)],check=True,capture_output=True)
            client=root/'web/rule-control'
            subprocess.run(['openssl','pkcs12','-in',str(client/'client.p12'),'-passin','file:'+str(client/'client.password'),'-nodes','-out',str(root/'client.pem')],check=True,capture_output=True)
            name='soc-v2-tls-test-'+uuid.uuid4().hex[:12]
            image='nginx:1.30.6-alpine-slim@sha256:dede8895648b461178c3bc604f7eed4423efe5220b2c4d839f5eb3d34ac3f8f7'
            subprocess.run(['docker','run','-d','--name',name,'--user',f'{os.getuid()}:{os.getgid()}','--read-only','--tmpfs','/tmp','--cap-drop','ALL','--security-opt','no-new-privileges:true','--add-host','kibana:127.0.0.1','-p','127.0.0.1::8443','-v',str(ROOT/'observability/rule-control/nginx.conf')+':/etc/nginx/nginx.conf:ro','-v',str(monitor/'rule-control')+':/run/rule-control:ro',image,'nginx','-g','daemon off;'],check=True,capture_output=True)
            try:
                port=subprocess.check_output(['docker','port',name,'8443/tcp'],text=True).strip().rsplit(':',1)[1]
                plain=ssl.create_default_context(cafile=str(monitor/'ca.crt'))
                verified=ssl.create_default_context(cafile=str(monitor/'ca.crt'));verified.load_cert_chain(str(root/'client.pem'))
                def status(path,method,context):
                    try:
                        with urllib.request.urlopen(urllib.request.Request('https://localhost:'+port+path,method=method),context=context,timeout=2) as response:return response.status
                    except urllib.error.HTTPError as error:
                        code=error.code;error.close();return code
                deadline=time.monotonic()+10
                while True:
                    try:
                        self.assertEqual(status('/forbidden','GET',plain),400);break
                    except OSError:
                        if time.monotonic()>deadline:raise
                        time.sleep(0.1)
                self.assertEqual(status('/forbidden','GET',verified),404)
                path='/s/flare-lab/api/detection_engine/rules'
                self.assertEqual(status(path,'DELETE',verified),403)
                self.assertEqual(status('/api/security/user','GET',verified),404)
                # Upstream is deliberately absent: 502 proves the authenticated, allowlisted route reached the proxy.
                self.assertEqual(status(path,'GET',verified),502)
            except Exception as error:
                logs=subprocess.check_output(['docker','logs',name],text=True,stderr=subprocess.STDOUT)
                raise AssertionError(str(error)+'; isolated proxy logs: '+logs) from error
            finally:subprocess.run(['docker','rm','-f',name],check=True,capture_output=True)
if __name__=='__main__':unittest.main()
