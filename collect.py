#!/usr/bin/env python3
"""Collecte périodique sur Linux/Raspberry Pi ; aucun accès administrateur requis en général."""
import argparse
import csv
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

import psutil

FIELDS = ['run_id','attempt','sample_index','timestamp_utc','elapsed_s','interval_s',
          'scope','target','metric','unit','value']
SHOULD_STOP = False


def on_signal(signum, frame):
    global SHOULD_STOP
    SHOULD_STOP = True


def read_text(path):
    try:
        return Path(path).read_text().strip()
    except (OSError, UnicodeDecodeError):
        return None


def num(s, divisor=1):
    try:
        v = float(s) / divisor
        return v if math.isfinite(v) else None
    except (ValueError, TypeError, OverflowError):
        return None


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds')


def add(dest, scope, target, name, unit, value):
    if value is not None and isinstance(value, (int, float)) and math.isfinite(value):
        dest[(scope, str(target), name, unit)] = float(value)


def snap_thermal(gauges):
    for zone in sorted(Path('/sys/class/thermal').glob('thermal_zone*')):
        label = read_text(zone/'type') or zone.name
        v = num(read_text(zone/'temp'), 1000)
        add(gauges, 'thermal', f'{zone.name}:{label}', 'temperature_c', 'C', v)
    for hw in sorted(Path('/sys/class/hwmon').glob('hwmon*')):
        hname = read_text(hw/'name') or hw.name
        for f in sorted(hw.glob('temp*_input')):
            label = read_text(f.with_name(f.name.replace('_input','_label'))) or f.stem
            add(gauges, 'thermal', f'{hw.name}:{hname}:{label}', 'temperature_c', 'C',
                num(read_text(f), 1000))


def snap_cpufreq(gauges):
    for cpu in sorted(Path('/sys/devices/system/cpu').glob('cpu[0-9]*')):
        if not cpu.name[3:].isdigit():
            continue
        c = cpu/'cpufreq'
        val = read_text(c/'scaling_cur_freq') or read_text(c/'cpuinfo_cur_freq')
        add(gauges, 'cpu_core', cpu.name, 'frequency_mhz', 'MHz', num(val, 1000))
        add(gauges, 'cpu_core', cpu.name, 'frequency_max_mhz', 'MHz',
            num(read_text(c/'scaling_max_freq'), 1000))
    # Fréquence du contrôleur mémoire si elle est exposée par le noyau.
    for dev in sorted(Path('/sys/class/devfreq').glob('*')):
        path = str(dev.resolve()).lower() + '/' + dev.name.lower()
        if any(keyword in path for keyword in ('dram','ddr','memory','mif','dmc')):
            add(gauges, 'memory_clock', dev.name, 'frequency_mhz', 'MHz',
                num(read_text(dev/'cur_freq'), 1e6))


def proc_cpu_stat():
    out = {}
    txt = read_text('/proc/stat') or ''
    for line in txt.splitlines():
        tokens = line.split()
        if not tokens or not re.fullmatch(r'cpu\d*', tokens[0]):
            continue
        try:
            # Champs CPU du noyau : user,nice,system,idle,iowait,irq,softirq,steal,guest,guest_nice
            values = list(map(int, tokens[1:]))
        except ValueError:
            continue
        out[tokens[0]] = values
    return out


def irq_counters(path):
    txt = read_text(path)
    if not txt:
        return {}
    lines = txt.splitlines()
    head = lines[0].split()
    cpus = [h for h in head if re.fullmatch(r'CPU\d+', h)]
    totals = {c: 0 for c in cpus}
    if not cpus:
        return totals
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < len(cpus) + 1 or not parts[0].endswith(':'):
            continue
        try:
            nums = list(map(int, parts[1:len(cpus)+1]))
        except ValueError:
            continue
        for c, n in zip(cpus, nums):
            totals[c] += n
    return totals


def vm_counters():
    out = {}
    wanted = {'pgfault','pgmajfault','pgpgin','pgpgout','pswpin','pswpout',
              'oom_kill','pgscan_kswapd','pgsteal_kswapd','allocstall'}
    for line in (read_text('/proc/vmstat') or '').splitlines():
        parts = line.split()
        if len(parts) == 2 and (parts[0] in wanted or parts[0].startswith('allocstall_')):
            try: out[parts[0]] = int(parts[1])
            except ValueError: pass
    return out


def command_clock(kind, subcmd, timeout=.3):
    try:
        result = subprocess.run(['vcgencmd', subcmd, kind] if kind else ['vcgencmd', subcmd],
                                capture_output=True, text=True, timeout=timeout, check=False)
        if result.returncode == 0:
            return result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


class Firmware:
    def __init__(self):
        self.available = bool(__import__('shutil').which('vcgencmd'))
        self.supported = {}

    def collect(self, gauges):
        if not self.available:
            return
        for name in ('arm','core','dram'):
            if self.supported.get(name) is False:
                continue
            res = command_clock(name, 'measure_clock')
            match = re.search(r'=(\d+)', res or '')
            if not match or int(match.group(1)) <= 0:
                self.supported[name] = False
                continue
            self.supported[name] = True
            add(gauges, 'firmware_clock', name, 'frequency_mhz', 'MHz',
                int(match.group(1)) / 1e6)
        if self.supported.get('throttled') is not False:
            res = command_clock('', 'get_throttled')
            match = re.search(r'0x([0-9a-fA-F]+)', res or '')
            if match:
                flags = int(match.group(1),16)
                self.supported['throttled'] = True
                for bit, label in [(0,'undervoltage_now'),(1,'freq_capped_now'),
                                   (2,'throttled_now'),(3,'soft_temp_limit_now'),
                                   (16,'undervoltage_past'),(17,'freq_capped_past'),
                                   (18,'throttled_past'),(19,'soft_temp_limit_past')]:
                    add(gauges, 'firmware', 'raspberry_pi', label, 'boolean', bool(flags & (1 << bit)))
            else:
                self.supported['throttled'] = False


def proc_thread_stats(pid):
    """Estimation par cœur : dernier processeur utilisé par chaque thread."""
    out = []
    for f in Path(f'/proc/{pid}/task').glob('*/stat'):
        try:
            content = f.read_text()
            rest = content[content.rfind(')')+2:].split()
            # Champs après comm : état au champ 3 ; utime=14, stime=15, cpu=39
            tick = float(os.sysconf('SC_CLK_TCK'))
            out.append((int(f.parent.name), int(rest[36]),
                        (int(rest[11]) + int(rest[12])) / tick))
        except (OSError, ValueError, IndexError):
            continue
    return out


class TreeSampler:
    def __init__(self, pid, collect_pss=False):
        self.root = psutil.Process(pid)
        self.previous = {}
        self.tprevious = {}
        self.collect_pss = collect_pss
        self.ever_observed = set()
        self.pss_observed = False

    def collect(self, gauges, rate, interval):
        try:
            procs = [self.root] + self.root.children(recursive=True)
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            procs = []
        counts = {'rss_bytes':0, 'vms_bytes':0, 'threads':0, 'fds':0,
                  'processes':0, 'uss_bytes':0, 'pss_bytes':0}
        batch = {'user_s':0, 'system_s':0, 'read_bytes':0, 'write_bytes':0,
                 'read_count':0, 'write_count':0, 'ctx_voluntary':0,
                 'ctx_involuntary':0, 'minor_faults':0, 'major_faults':0}
        core_time = {}
        core_threads = {}
        for proc in procs:
            try:
                if proc.status() == psutil.STATUS_ZOMBIE:
                    continue
                identity = (proc.pid, proc.create_time())
                mem = proc.memory_info()
                cpu = proc.cpu_times()
                counts['rss_bytes'] += mem.rss
                counts['vms_bytes'] += mem.vms
                counts['threads'] += proc.num_threads()
                counts['processes'] += 1
                if hasattr(proc, 'num_fds'):
                    counts['fds'] += proc.num_fds()
                if self.collect_pss:
                    try:
                        full = proc.memory_full_info()
                        counts['pss_bytes'] += getattr(full, 'pss', 0)
                        counts['uss_bytes'] += getattr(full, 'uss', 0)
                        self.pss_observed = True
                    except (psutil.AccessDenied, OSError, psutil.NoSuchProcess):
                        pass
                cur = {'user_s':cpu.user, 'system_s':cpu.system}
                try:
                    io = proc.io_counters()
                    for k in ('read_bytes','write_bytes','read_count','write_count'):
                        cur[k] = getattr(io, k, 0)
                except (psutil.AccessDenied, OSError, psutil.NoSuchProcess, AttributeError):
                    pass
                try:
                    ctx = proc.num_ctx_switches()
                    cur['ctx_voluntary'] = ctx.voluntary
                    cur['ctx_involuntary'] = ctx.involuntary
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    pass
                # Défauts de page dans /proc/pid/stat (champs Linux 10 et 12).
                stat = read_text(f'/proc/{proc.pid}/stat')
                if stat:
                    rest = stat[stat.rfind(')')+2:].split()
                    cur['minor_faults'] = int(rest[7])
                    cur['major_faults'] = int(rest[9])
                last = self.previous.get(identity, {})
                for key, value in cur.items():
                    batch[key] += max(0, value - last.get(key, 0))
                self.previous[identity] = cur
                self.ever_observed.update(cur)
                for tid, cpu_num, total in proc_thread_stats(proc.pid):
                    thrid = (proc.pid, identity[1], tid)
                    delta = max(0, total - self.tprevious.get(thrid, 0))
                    self.tprevious[thrid] = total
                    core_time[cpu_num] = core_time.get(cpu_num, 0) + delta
                    core_threads[cpu_num] = core_threads.get(cpu_num, 0) + 1
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError, ValueError):
                continue
        for metric in ('rss_bytes','vms_bytes','threads','processes','fds'):
            add(gauges, 'process_tree', 'all', metric, 'bytes' if metric.endswith('_bytes') else 'count', counts[metric])
        if self.collect_pss and self.pss_observed:
            for metric in ('uss_bytes','pss_bytes'):
                add(gauges, 'process_tree', 'all', metric, 'bytes', counts[metric])
        if interval > 0:
            for metric, val in batch.items():
                if metric not in self.ever_observed:
                    continue
                unit = 'bytes/s' if 'bytes' in metric else ('CPU-%' if metric in ('user_s','system_s') else 'count/s')
                v = val / interval * (100 if metric in ('user_s','system_s') else 1)
                add(rate,'process_tree','all',metric + ('_cpu_pct' if metric in ('user_s','system_s') else '_per_s'),unit,v)
            add(rate,'process_tree','all','cpu_total_pct_one_cpu','CPU-%',
                (batch['user_s'] + batch['system_s']) / interval * 100)
            add(rate,'process_tree','all','cpu_total_pct_machine','%',
                (batch['user_s'] + batch['system_s']) / interval * 100 / (psutil.cpu_count() or 1))
            for cpu_num, value in core_time.items():
                add(rate,'process_last_core',f'cpu{cpu_num}', 'thread_cpu_pct_estimate','CPU-%',value/interval*100)
        for cpu_num, n in core_threads.items():
            add(gauges,'process_last_core',f'cpu{cpu_num}','thread_count_snapshot','count',n)


class SystemSampler:
    def __init__(self, results_path):
        self.prev = None
        self.firmware = Firmware()
        self.results_path = Path(results_path)

    def snapshot(self):
        gauges, counters = {}, {}
        cpu = proc_cpu_stat()
        for c, values in cpu.items():
            counters[('cpu_times',c)] = values
        m = psutil.virtual_memory()
        for name in ('total','available','used','free','cached','buffers','shared','active','inactive'):
            add(gauges,'memory','system',name+'_bytes','bytes',getattr(m,name,None))
        add(gauges,'memory','system','used_pct','%',m.percent)
        sw = psutil.swap_memory()
        for k in ('total','used','free'):
            add(gauges,'swap','system',k+'_bytes','bytes',getattr(sw,k,None))
        add(gauges,'swap','system','used_pct','%',sw.percent)
        for idx, v in enumerate(os.getloadavg()):
            add(gauges,'system','all',('load_1m','load_5m','load_15m')[idx],'count',v)
        add(gauges,'system','all','running_tasks','count',len(psutil.pids()))
        try:
            du = psutil.disk_usage(str(self.results_path))
            add(gauges,'storage','results_filesystem','used_pct','%',du.percent)
            add(gauges,'storage','results_filesystem','free_bytes','bytes',du.free)
        except OSError:
            pass
        st = psutil.cpu_stats()
        for x in ('ctx_switches','interrupts','soft_interrupts','syscalls'):
            val = getattr(st,x,None)
            if val is not None and val > 0:
                counters[('kernel', x)] = val
        for k,v in vm_counters().items():
            counters[('vmstat',k)] = v
        for k,v in irq_counters('/proc/interrupts').items():
            counters[('interrupt_core',k)] = v
        for k,v in irq_counters('/proc/softirqs').items():
            counters[('softirq_core',k)] = v
        disks = psutil.disk_io_counters(perdisk=True) or {}
        for disk,d in disks.items():
            for name in ('read_bytes','write_bytes','read_count','write_count',
                         'read_time','write_time','busy_time'):
                val = getattr(d,name,None)
                if val is not None:
                    counters[('disk:'+disk,name)] = val
        interfaces = psutil.net_io_counters(pernic=True) or {}
        for dev,net in interfaces.items():
            for name in ('bytes_sent','bytes_recv','packets_sent','packets_recv',
                         'errin','errout','dropin','dropout'):
                counters[('network:'+dev,name)] = getattr(net,name,0)
        snap_cpufreq(gauges)
        snap_thermal(gauges)
        self.firmware.collect(gauges)
        for p in Path('/sys/class/powercap').glob('**/energy_uj'):
            value = num(read_text(p))
            if value is not None:
                counters[('powercap',p.parent.name)] = value
        return gauges, counters

    def rates(self, new, elapsed):
        gauges, counters = new
        if self.prev is None or elapsed <= 0:
            self.prev = new
            return gauges, {}
        oldgauges, oldcounters = self.prev
        rates = {}
        for (kind,target), new_times in [(k,v) for k,v in counters.items() if k[0] == 'cpu_times']:
            old_times = oldcounters.get((kind,target))
            if not old_times or len(old_times) < 4:
                continue
            delta = [max(0, a - b) for a,b in zip(new_times, old_times)]
            total = sum(delta[:8])  # sans guest/guest_nice déjà inclus dans user/nice
            if total:
                scope = 'cpu_core' if target != 'cpu' else 'cpu_system'
                # Champs Linux : user,nice,system,idle,iowait,irq,softirq,steal
                for i,label in enumerate(['user','nice','system','idle','iowait','irq','softirq','steal']):
                    if i < len(delta):
                        add(rates,scope,target,label+'_pct','%',100*delta[i]/total)
                add(rates,scope,target,'busy_pct','%',
                    100*(total-delta[3]-(delta[4] if len(delta)>4 else 0))/total)
        for key,v in counters.items():
            if key[0] == 'cpu_times':
                continue
            previous = oldcounters.get(key)
            if previous is None or not isinstance(previous,(int,float)) or not isinstance(v,(int,float)):
                continue
            delta = v - previous
            if delta < 0:
                continue  # remise à zéro ou dépassement du compteur
            scope_key, name = key
            if scope_key.startswith('disk:'):
                scope,target = 'disk',scope_key[5:]
                unit = 'bytes/s' if 'bytes' in name else ('ms/s' if 'time' in name else 'count/s')
            elif scope_key.startswith('network:'):
                scope,target = 'network',scope_key[8:]
                unit = 'bytes/s' if 'bytes' in name else 'count/s'
            elif scope_key == 'powercap':
                scope,target,unit = 'powercap',name,'W'
                add(rates,scope,target,'power_w','W',delta/(elapsed*1e6))
                continue
            elif scope_key == 'interrupt_core':
                scope,target,unit = 'interrupt_core',name,'count/s'
                name = 'interrupts'
            elif scope_key == 'softirq_core':
                scope,target,unit = 'softirq_core',name,'count/s'
                name = 'softirqs'
            else:
                scope,target,unit = scope_key,'all','count/s'
            add(rates,scope,target,name+'_per_s',unit,delta/elapsed)
        self.prev = new
        return gauges, rates


def atomic_json(path, obj):
    tmp = Path(str(path)+'.tmp')
    tmp.write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n')
    os.replace(tmp,path)


def terminate_group(pid):
    try: os.killpg(pid, signal.SIGTERM)
    except ProcessLookupError: return
    t0 = time.monotonic()
    while time.monotonic()-t0 < 2:
        time.sleep(.05)
        # killpg ne permet pas de distinguer un processus chef de groupe devenu zombie.
    try: os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError: pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--output',required=True)
    ap.add_argument('--run', type=int, required=True)
    ap.add_argument('--attempt', type=int, required=True)
    ap.add_argument('--interval',type=float,default=1)
    ap.add_argument('--collect-pss',type=int,default=0)
    ap.add_argument('command',nargs=argparse.REMAINDER)
    args = ap.parse_args()
    command = args.command[1:] if args.command and args.command[0]=='--' else args.command
    if not command:
        ap.error('programme manquant après --')
    for sig in (signal.SIGTERM,signal.SIGINT,signal.SIGHUP):
        signal.signal(sig,on_signal)
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    sampler = SystemSampler(out)
    prev_time = time.monotonic()
    sampler.rates(sampler.snapshot(),1)  # Mesure de référence avant le lancement de la charge.
    stdout = (out/'stdout.log').open('w')
    stderr = (out/'stderr.log').open('w')
    try:
        proc = subprocess.Popen(command, stdout=stdout,stderr=stderr,
                                start_new_session=True, close_fds=True)
    except OSError as e:
        stderr.write(f'Impossible de lancer le programme : {e}\n')
        stdout.close();stderr.close()
        return 127
    begin = time.monotonic()
    start_utc = utcnow()
    tree = TreeSampler(proc.pid, collect_pss=bool(args.collect_pss))
    index = 0
    waited = None
    interrupted = False
    next_tick = begin + args.interval
    part = out/'samples.csv.part'
    with part.open('w',newline='',buffering=1024*1024) as raw:
        writer = csv.writer(raw)
        writer.writerow(FIELDS)
        while True:
            if SHOULD_STOP:
                interrupted = True
                terminate_group(proc.pid)
                try: waited = os.wait4(proc.pid,0)
                except ChildProcessError: pass
                break
            now = time.monotonic()
            if now < next_tick:
                # Détecter la fin du programme sans arrondir la durée courte
                # à la période d’échantillonnage suivante.
                try:
                    pid, status, usage = os.wait4(proc.pid, os.WNOHANG)
                    if pid:
                        waited = (pid, status, usage)
                except ChildProcessError:
                    pass
                if not waited:
                    time.sleep(min(.05, next_tick-now))
                    continue
            capture_start = time.monotonic()
            now = capture_start
            elapsed = max(now - prev_time,1e-8)
            index += 1
            sys_gauges, sys_rates = sampler.rates(sampler.snapshot(),elapsed)
            proc_gauges, proc_rates = {}, {}
            tree.collect(proc_gauges,proc_rates,elapsed)
            add(sys_gauges,'monitor','all','sample_collection_s','s',time.monotonic()-capture_start)
            all_metrics = {}
            all_metrics.update(sys_gauges);all_metrics.update(sys_rates)
            all_metrics.update(proc_gauges);all_metrics.update(proc_rates)
            elapsed_run = time.monotonic()-begin
            date = utcnow()
            for (scope,target,metric,unit),value in sorted(all_metrics.items()):
                writer.writerow((args.run,args.attempt,index,date,
                                 f'{elapsed_run:.6f}',f'{elapsed:.6f}',
                                 scope,target,metric,unit,f'{value:.9g}'))
            raw.flush()
            prev_time = capture_start
            next_tick += args.interval
            if next_tick <= time.monotonic():
                next_tick = time.monotonic() + args.interval
            if waited:
                break
            try:
                pid,status,usage = os.wait4(proc.pid,os.WNOHANG)
            except ChildProcessError:
                break
            if pid:
                waited = (pid,status,usage)
                break
        if not interrupted and waited:
            _,status,ru = waited
            exit_code = os.waitstatus_to_exitcode(status)
            wall = time.monotonic()-begin
            final_metrics = {
                'wall_s':('s',wall),'user_s':('s',ru.ru_utime),
                'sys_s':('s',ru.ru_stime),
                'max_rss_kib':('KiB',ru.ru_maxrss),
                'minor_faults':('count',ru.ru_minflt),
                'major_faults':('count',ru.ru_majflt),
                'ctx_voluntary':('count',ru.ru_nvcsw),
                'ctx_involuntary':('count',ru.ru_nivcsw),
                'block_input_ops':('count',ru.ru_inblock),
                'block_output_ops':('count',ru.ru_oublock),
                'exit_code':('code',exit_code),
                'samples_recorded':('count',index),
            }
            date = utcnow()
            for name,(unit,val) in final_metrics.items():
                writer.writerow([args.run,args.attempt,index+1,date,
                                 f'{wall:.6f}',0,'execution','program',
                                 name,unit,f'{val:.9g}'])
    stdout.close();stderr.close()
    if interrupted or not waited:
        atomic_json(out/'interrupted.json', {'interrupted_utc':utcnow(),
                                            'command':command,'samples_recorded':index})
        print('Interruption : tentative incomplète conservée (elle sera relancée).',file=sys.stderr)
        return 130
    os.replace(part,out/'samples.csv')
    metadata = {'start_utc':start_utc,'end_utc':utcnow(),'run_id':args.run,
                'attempt':args.attempt,'command':command,'interval_s':args.interval,
                'exit_code':exit_code,'wall_s':wall,'user_s':ru.ru_utime,
                'sys_s':ru.ru_stime,'samples_recorded':index,
                'collector_version':'1.0',
                'boot_id':read_text('/proc/sys/kernel/random/boot_id'),
                'kernel':os.uname().release}
    atomic_json(out/'run.json',metadata)
    print(f'  sortie={exit_code} durée={wall:.3f} s utilisateur={ru.ru_utime:.3f} s système={ru.ru_stime:.3f} s échantillons={index}')
    return 0 if exit_code==0 else min(255,max(1,exit_code))

if __name__=='__main__':
    sys.exit(main())
