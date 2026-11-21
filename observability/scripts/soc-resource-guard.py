#!/usr/bin/env python3
"""Read-only host readiness assessment. No service, EC2, swap or data mutation. Optional report/state writes are atomic."""
import argparse
from datetime import datetime, timezone
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

MIB = 1024 * 1024
ROOT = Path(__file__).resolve().parents[2]


def memory():
    values = {}
    for line in Path('/proc/meminfo').read_text().splitlines():
        key, value = line.split(':', 1)
        if key in ('MemTotal', 'MemAvailable', 'SwapTotal'):
            values[key] = int(value.split()[0]) // 1024
    return values


def cpu():
    values = [int(value) for value in Path('/proc/stat').read_text().splitlines()[0].split()[1:]]
    return {'total': sum(values[:8]), 'idle': values[3] + values[4]}


def assess(profile, sample, phase='demo', previous=None):
    """Pure evaluator; budgets are limits, not measured RSS. Failure always blocks a new run."""
    reasons, warnings = [], []
    failure_latched=bool((previous or {}).get('failure_latched'))
    total = sample.get('memory_total_mib', 0)
    available = sample.get('memory_available_mib', 0)
    required = sum(profile['services'].values()) + sum(profile.get('one_shots',{}).values()) + profile['host_reserve_mib']
    if total < required:
        reasons.append('PROFILE_EXCEEDS_HOST_MEMORY')
    need = required if phase == 'startup' else profile['host_reserve_mib']
    if phase == 'browser':
        need += sum(profile['services'].values())
    now = sample.get('unix_time', time.time())
    if previous and not 0 < now - previous.get('unix_time', 0) <= 15:
        previous = None
    if available < need:
        sample['low_memory_samples'] = (previous or {}).get('low_memory_samples', 0) + 1
        # New work is blocked immediately. An existing runner has two samples
        # to finish an in-flight request before it must stop generating traffic.
        reasons.append('MEMORY_HEADROOM_LOW')
    for name, rule in profile['disk_rules'].items():
        disk = sample.get('disks', {}).get(name)
        if not disk:
            reasons.append('DISK_UNKNOWN:' + name)
        elif disk['free_mib'] < rule['min_free_mib'] or disk['used_percent'] >= rule['max_used_percent']:
            reasons.append('DISK_HEADROOM_LOW:' + name)
    if sample.get('oom_or_unexpected_restart') or failure_latched:
        sample['failure_latched']=True
        reasons.append('UNEXPECTED_CONTAINER_RESTART')
    if phase!='startup' and not set(profile.get('running_services',[])).issubset(set(sample.get('container_services',[]))):
        reasons.append('CONTAINER_INVENTORY_UNKNOWN')
    if profile.get('container_memory_guard') and phase != 'startup':
        readings = sample.get('container_memory_percent', {})
        expected = set(profile['running_services'])
        if set(readings) != expected:
            reasons.append('CONTAINER_MEMORY_UNKNOWN')
        else:
            old_since = (previous or {}).get('container_pressure_since', {})
            since = {service: old_since.get(service, now) for service, pct in readings.items() if pct > 90}
            sample['container_pressure_since'] = since
            if any(now - started >= 30 for started in since.values()):
                reasons.append('CONTAINER_MEMORY_PRESSURE')
    if 'source_log_budget_mib' in profile:
        usage=sample.get('source_log_mib')
        if usage is None: reasons.append('SOURCE_LOG_USAGE_UNKNOWN')
        elif usage>=profile['source_log_budget_mib']: reasons.append('SOURCE_LOG_BUDGET_EXCEEDED')
    cpu_pct = sample.get('cpu_percent')
    if cpu_pct is None:
        reasons.append('CPU_UNKNOWN')
    if cpu_pct is not None and cpu_pct > 85:
        since = previous.get('high_cpu_since', now) if previous else now
        sample['high_cpu_since'] = since
        if now - since >= 60:
            reasons.append('CPU_PRESSURE')
        else:
            warnings.append('CPU_HIGH')
    if sample.get('swap_total_mib', 0) == 0:
        warnings.append('NO_SWAP')
    fatal = [reason for reason in reasons if reason != 'MEMORY_HEADROOM_LOW']
    stop = bool(fatal) or sample.get('low_memory_samples', 0) >= 3
    return {
        'state': 'BLOCKED' if reasons else 'WARNING' if warnings else 'READY',
        'can_start': not reasons,
        'stop_generation': stop,
        'profile': profile['name'],
        'phase': phase,
        'required_memory_mib': required,
        'reasons': reasons,
        'warnings': warnings,
        'collected_at': datetime.fromtimestamp(now, timezone.utc).isoformat(),
        'sample': sample,
    }


def atomic_json(path, data):
    if not path.is_absolute() or path.is_symlink() or not path.parent.is_dir() or path.parent.resolve() != path.parent:
        raise ValueError('Report requires an existing private absolute directory and a regular destination')
    if path.parent.stat().st_uid != os.getuid() or path.parent.stat().st_mode & 0o022:
        raise ValueError('Report directory must be owner controlled')
    fd, temporary = tempfile.mkstemp(prefix='.resource-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as output:
            os.fchmod(output.fileno(), 0o640)
            json.dump(data, output, separators=(',', ':'))
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)


def inspect_containers(names, previous=None):
    if not names:
        return {}
    if len(names)>32 or len(names)!=len(set(names)) or any(not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',name) for name in names):
        raise ValueError('Invalid container inventory')
    # Never retrieve Config.Env (which can contain service credentials).
    template='{"id":{{json .Id}},"service":{{json (index .Config.Labels "com.docker.compose.service")}},"oom":{{json .State.OOMKilled}},"running":{{json .State.Running}},"started_at":{{json .State.StartedAt}},"restarts":{{json .RestartCount}}}'
    result = subprocess.run(['docker', 'inspect', '--type', 'container', '--format', template, *names],
                            capture_output=True, timeout=5, check=True)
    if len(result.stdout) > 2 * 1024 * 1024:
        raise ValueError('Container inspection exceeded budget')
    rows = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    containers = {}
    for row in rows:
        containers[row['id']] = {'restarts': row['restarts'],
                                  'started_at': row['started_at'],
                                  'running': row['running'], 'oom': row['oom'],'service':row['service']}
    if len(containers) != len(names):
        raise ValueError('Incomplete container inspection')
    return containers


def inspect_memory(names, containers):
    result = subprocess.run(['docker', 'stats', '--no-stream', '--format',
                             '{{.ID}} {{.MemPerc}}', *names],
                            capture_output=True, text=True, timeout=5, check=True)
    if len(result.stdout) > 8192:
        raise ValueError('Container memory report too large')
    readings = {}
    for line in result.stdout.splitlines():
        short_id, value = line.split()
        matches = [data['service'] for key, data in containers.items()
                   if key.startswith(short_id)]
        if len(matches) != 1 or matches[0] in readings or not re.fullmatch(r'\d+(?:\.\d+)?%', value):
            raise ValueError('Invalid container memory report')
        readings[matches[0]] = float(value[:-1])
    return readings


def source_log_usage(paths):
    if not paths:return None
    total=0;entries=0
    for directory in paths:
        if not directory.is_absolute() or directory.is_symlink() or not directory.is_dir():
            raise ValueError('Invalid source log directory')
        for path in directory.iterdir():
            entries+=1
            if entries > 10000:
                raise ValueError('Source log inventory unknown')
            if path.is_symlink():
                # The stock Nginx image keeps these stdout/stderr aliases beside the producer file.
                if {'access.log': '/dev/stdout', 'error.log': '/dev/stderr'}.get(path.name) == os.readlink(path):
                    continue
                raise ValueError('Source log inventory unknown')
            if not path.is_file():
                raise ValueError('Source log inventory unknown')
            total += path.stat().st_size
    return total/MIB


def collect(disks, previous=None, containers=None, log_paths=()):
    mem = memory()
    ticks = cpu()
    percent = None
    old = (previous or {}).get('cpu_ticks')
    if old and ticks['total'] > old['total']:
        percent = round(100 * (1 - (ticks['idle'] - old['idle']) / (ticks['total'] - old['total'])), 2)
    sample = {'unix_time': time.time(), 'memory_total_mib': mem['MemTotal'],
              'memory_available_mib': mem['MemAvailable'], 'swap_total_mib': mem['SwapTotal'],
              'cpu_ticks': ticks, 'cpu_percent': percent, 'disks': {}}
    sample['source_log_mib']=source_log_usage(log_paths)
    if containers is not None:
        sample['containers'] = containers
        sample['container_services']=[value['service'] for value in containers.values() if value.get('service')]
        old_containers = (previous or {}).get('containers')
        sample['oom_or_unexpected_restart'] = any(
            item['oom'] or not item['running'] or item['restarts'] > 0
            for item in containers.values())
        if old_containers is not None and containers != old_containers:
            sample['oom_or_unexpected_restart'] = True
    for name, path in disks.items():
        usage = shutil.disk_usage(path)
        sample['disks'][name] = {'free_mib': usage.free // MIB, 'used_percent': round(100 * usage.used / usage.total, 2)}
    return sample


def probe(profile, args, previous=None):
    try:
        if previous is None and args.state and args.state.exists():
            if args.state.is_symlink() or args.state.stat().st_size > 32768:
                raise ValueError('Invalid resource state')
            previous = json.loads(args.state.read_text()).get('sample')
        disks = {'root': Path('/')}
        if 'elastic' in profile['disk_rules']:
            if not args.elastic_path.is_mount():
                raise ValueError('Elasticsearch data must be an independently mounted volume')
            disks['elastic'] = args.elastic_path
        containers = inspect_containers(args.container, previous) if args.container else None
        sample = collect(disks, previous, containers, args.log_path)
        if sample['cpu_percent'] is None:
            # A standalone invocation needs two samples for an actual CPU rate.
            time.sleep(0.2)
            sample = collect(disks, sample, containers, args.log_path)
        if profile.get('container_memory_guard') and args.phase != 'startup' and containers:
            sample['container_memory_percent'] = inspect_memory(args.container, containers)
        result = assess(profile, sample, args.phase, previous)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        result = {'state': 'UNKNOWN', 'can_start': False, 'stop_generation': True,
                  'profile': args.profile, 'phase': args.phase,
                  'reasons': ['RESOURCE_PROBE_FAILED'], 'warnings': [],
                  'collected_at': datetime.now(timezone.utc).isoformat(), 'sample': {}}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', required=True, choices=('web-8', 'monitor-8', 'monitor-16', 'local-build', 'local-browser', 'local-native-rules'))
    parser.add_argument('--phase', choices=('startup', 'demo', 'browser'), default='demo')
    parser.add_argument('--elastic-path', type=Path, default=Path('/srv/elastic'))
    parser.add_argument('--report', type=Path)
    parser.add_argument('--state', type=Path)
    parser.add_argument('--log-path', type=Path, action='append', default=[],help='Existing producer-only log directory; reads sizes only and never deletes data')
    parser.add_argument('--watch', action='store_true', help='Refresh the private report every five seconds; never changes services')
    parser.add_argument('--container', action='append', default=[],
                        help='Exact running container name; repeat for each required service')
    args = parser.parse_args()
    profile = json.loads((ROOT / 'observability/resource-profiles' / (args.profile + '.json')).read_text())
    previous = None
    while True:
        result = probe(profile, args, previous)
        if args.report:
            atomic_json(args.report, result)
        if args.state:
            atomic_json(args.state, result)
        print(json.dumps(result, separators=(',', ':')), flush=True)
        if not args.watch:
            raise SystemExit(0 if result['can_start'] else 3)
        previous = result['sample']
        time.sleep(5)

if __name__ == '__main__':
    main()
