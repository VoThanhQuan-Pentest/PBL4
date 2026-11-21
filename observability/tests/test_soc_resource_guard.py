import importlib.util
import json
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('guard',ROOT/'observability/scripts/soc-resource-guard.py')
guard=importlib.util.module_from_spec(spec);spec.loader.exec_module(guard)
class ResourceGuardTest(unittest.TestCase):
    def profile(self,name):return json.loads((ROOT/'observability/resource-profiles'/f'{name}.json').read_text())
    def sample(self):return {'unix_time':100,'memory_total_mib':16384,'memory_available_mib':10000,'swap_total_mib':0,'cpu_percent':10,'source_log_mib':0,'container_services':['app','db','redis','gateway','nginx','filebeat','elasticsearch','logstash','kibana','rule-control'],'disks':{'root':{'free_mib':40000,'used_percent':60},'elastic':{'free_mib':30000,'used_percent':50}}}
    def test_monitor_envelope_rejects_an_eight_gib_host(self):
        sample=self.sample();sample['memory_total_mib']=8192
        result=guard.assess(self.profile('monitor-16'),sample)
        self.assertFalse(result['can_start']);self.assertIn('PROFILE_EXCEEDS_HOST_MEMORY',result['reasons'])
    def test_pressure_unknown_disk_and_restart_fail_closed(self):
        for mutate in [lambda s:s.update(memory_available_mib=1000),lambda s:s['disks'].pop('elastic'),lambda s:s.update(oom_or_unexpected_restart=True),lambda s:s['disks']['root'].update(free_mib=100)]:
            sample=self.sample();mutate(sample);self.assertFalse(guard.assess(self.profile('monitor-16'),sample)['can_start'])
    def test_browser_budget_and_cpu_duration(self):
        sample=self.sample();sample['memory_available_mib']=4000
        self.assertFalse(guard.assess(self.profile('local-browser'),sample,'browser')['can_start'])
        sample=self.sample();sample['cpu_percent']=90
        self.assertTrue(guard.assess(self.profile('web-8'),sample)['can_start'])
        sample['unix_time']=165
        self.assertFalse(guard.assess(self.profile('web-8'),sample,previous={'unix_time':160,'high_cpu_since':100})['can_start'])
    def test_zero_swap_is_advisory_only(self):
        result=guard.assess(self.profile('web-8'),self.sample())
        self.assertTrue(result['can_start']);self.assertIn('NO_SWAP',result['warnings'])
    def test_runtime_memory_grace_never_allows_new_work(self):
        previous=None
        for index in range(3):
            sample=self.sample();sample.update(unix_time=100+5*index,memory_available_mib=1000)
            result=guard.assess(self.profile('web-8'),sample,previous=previous)
            self.assertFalse(result['can_start'])
            self.assertEqual(index==2,result['stop_generation'])
            previous=result['sample']
    def test_stale_samples_reset_pressure_and_unknown_cpu_blocks(self):
        sample=self.sample();sample.update(unix_time=200,cpu_percent=90)
        result=guard.assess(self.profile('web-8'),sample,previous={'unix_time':100,'high_cpu_since':100})
        self.assertNotIn('CPU_PRESSURE',result['reasons'])
        sample=self.sample();sample['cpu_percent']=None
        self.assertFalse(guard.assess(self.profile('web-8'),sample)['can_start'])
    def test_restart_fault_remains_latched_until_explicit_rebaseline(self):
        sample=self.sample();sample['oom_or_unexpected_restart']=True
        bad=guard.assess(self.profile('web-8'),sample)
        sample=self.sample();sample['unix_time']=10000
        self.assertFalse(guard.assess(self.profile('web-8'),sample,previous=bad['sample'])['can_start'])
        self.assertTrue(guard.assess(self.profile('web-8'),self.sample())['can_start'])
    def test_monitor8_stops_after_sustained_container_pressure(self):
        profile = self.profile('monitor-8')
        sample = self.sample()
        sample.update(memory_total_mib=8192, memory_available_mib=7500)
        self.assertTrue(guard.assess(profile, sample, 'startup')['can_start'])
        self.assertIn('CONTAINER_MEMORY_UNKNOWN', guard.assess(profile, sample)['reasons'])
        previous = None
        for second in range(100, 131, 5):
            sample = self.sample()
            sample.update(unix_time=second, memory_total_mib=8192, memory_available_mib=3000,
                          container_memory_percent={service: 94 if service == 'kibana' else 60
                                                    for service in profile['running_services']})
            result = guard.assess(profile, sample, previous=previous)
            self.assertEqual(second == 130, result['stop_generation'])
            previous = result['sample']

    def test_stock_nginx_stdio_aliases_are_not_followed(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path/'access.json.log').write_bytes(b'a' * 1024)
            (path/'access.log').symlink_to('/dev/stdout')
            (path/'error.log').symlink_to('/dev/stderr')
            self.assertEqual(guard.source_log_usage([path]), 1024 / guard.MIB)
            (path/'unexpected').symlink_to('/dev/stdout')
            with self.assertRaises(ValueError):
                guard.source_log_usage([path])

if __name__=='__main__':unittest.main()
