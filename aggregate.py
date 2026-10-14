#!/usr/bin/env python3
"""Validation des répétitions et reconstruction déterministe des fichiers CSV."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import platform
import sys
from collections import defaultdict

import psutil

RAW_FIELDS = ['run_id','attempt','sample_index','timestamp_utc','elapsed_s','interval_s',
              'scope','target','metric','unit','value']
RED_FIELDS = ['level','run_id','attempt','scope','target','metric','unit',
              'samples','mean','stddev','min','max']


def atomically_write_json(path, obj):
    target = Path(path)
    temporary = target.with_name('.'+target.name+'.tmp')
    with temporary.open('w') as file:
        json.dump(obj,file,indent=2,ensure_ascii=False)
        file.write('\n');file.flush();os.fsync(file.fileno())
    os.replace(temporary,target)


def fsync_and_replace(fileobj, name):
    fileobj.flush();os.fsync(fileobj.fileno());fileobj.close()
    os.replace(name+'.tmp',name)


def read_json(path):
    return json.loads(Path(path).read_text())


def sha256(path):
    hash = hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):
            hash.update(chunk)
    return hash.hexdigest()


def hardware_info():
    info = dict(hostname=platform.node(),machine=platform.machine(),
                kernel=platform.release(),python=platform.python_version(),
                cpu_logical=psutil.cpu_count(),cpu_physical=psutil.cpu_count(logical=False),
                mem_bytes=psutil.virtual_memory().total)
    try:
        info['boot_id'] = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        info['cpuinfo'] = Path('/proc/cpuinfo').read_text()[:10000]
    except OSError:
        pass
    info['cpu_governors'] = {}
    for governor in Path('/sys/devices/system/cpu').glob('cpu[0-9]*/cpufreq/scaling_governor'):
        try:
            info['cpu_governors'][governor.parts[-3]] = governor.read_text().strip()
        except OSError:
            pass
    return info


def do_init(args):
    path = Path(args.results)
    path.mkdir(parents=True,exist_ok=True)
    cmd = args.command[1:] if args.command and args.command[0]=='--' else args.command
    if not cmd:
        raise ValueError('PROGRAM est vide')
    new = {'schema':1,'command':cmd,'interval_s':float(args.interval),
           'hardware': hardware_info()}
    config = path/'experiment.json'
    if config.exists():
        old = read_json(config)
        for k in ('schema','command','interval_s'):
            if old.get(k)!=new[k]:
                raise ValueError(f'Configuration modifiée : {k}. Choisissez un autre RESULTS_DIR.')
        if old.get('hardware',{}).get('hostname') != new['hardware']['hostname']:
            raise ValueError('Machine différente : ne mélangez pas les résultats de plusieurs appareils.')
    else:
        atomically_write_json(config,new)
    print('Expérience :',repr(cmd),'intervalle :',args.interval,'sortie :',args.results)


def do_commit(args):
    path = Path(args.results)/'runs'/f'run_{args.run:04d}'
    if (path/'done.json').exists():
        raise ValueError(f'Répétition {args.run} déjà validée')
    sub = path/f'attempt_{args.attempt:03d}'
    run = read_json(sub/'run.json')
    config = read_json(Path(args.results)/'experiment.json')
    if run['command']!=config['command'] or run['interval_s']!=config['interval_s']:
        raise ValueError('Incohérence entre l’exécution et la configuration')
    if run['run_id']!=args.run or run['attempt']!=args.attempt:
        raise ValueError('Identifiant de répétition incohérent')
    if run['exit_code']!=0 and not args.allow_nonzero:
        raise ValueError(f'Échec de la répétition (code de sortie : {run["exit_code"]})')
    samples = sub/'samples.csv'
    with samples.open(newline='') as f:
        rd = csv.reader(f)
        if next(rd,None)!=RAW_FIELDS or next(rd,None) is None:
            raise ValueError('CSV des échantillons absent ou vide')
    atomically_write_json(path/'done.json', {
        'run_id':args.run,'attempt':args.attempt,'attempt_folder':sub.name,
        'sha256_samples':sha256(samples),'exit_code':run['exit_code'],
        'wall_s':run['wall_s']})


class Stat:
    __slots__ = ('n','mean','m2','minimum','maximum')
    def __init__(self):
        self.n=0;self.mean=0.;self.m2=0.;self.minimum=float('inf');self.maximum=-float('inf')
    def put(self,x):
        self.n+=1
        d=x-self.mean
        self.mean+=d/self.n
        self.m2+=d*(x-self.mean)
        self.minimum=min(self.minimum,x)
        self.maximum=max(self.maximum,x)
    def to_fields(self):
        return [self.n,format(self.mean,'.12g'),
                format((self.m2/(self.n-1))**.5,'.12g') if self.n>1 else '0',
                format(self.minimum,'.12g'),format(self.maximum,'.12g')]


def do_rebuild(args):
    base = Path(args.results)
    data = base/'data';data.mkdir(exist_ok=True,parents=True)
    raw = str(data/'raw_samples.csv')
    reduced = str(data/'reduced_means.csv')
    # Reconstruction déterministe à partir des répétitions validées et immuables.
    overall = defaultdict(Stat)
    total_runs = 0
    with open(raw+'.tmp','w',newline='') as raw_file, open(reduced+'.tmp','w',newline='') as red_file:
        raw_csv = csv.writer(raw_file)
        red_csv = csv.writer(red_file)
        raw_csv.writerow(RAW_FIELDS)
        red_csv.writerow(RED_FIELDS)
        for folder in sorted((base/'runs').glob('run_[0-9]*')):
            done_path = folder/'done.json'
            if not done_path.exists():
                continue
            done = read_json(done_path)
            fpath = folder/done['attempt_folder']/'samples.csv'
            if not fpath.exists():
                raise ValueError(f'CSV d’une répétition validée introuvable : {fpath}')
            # Vérification SHA-256 pour détecter les modifications accidentelles.
            if sha256(fpath)!=done['sha256_samples']:
                raise ValueError(f'CSV validé modifié ou endommagé : {fpath}')
            per_run = defaultdict(Stat)
            with fpath.open(newline='') as file:
                reader = csv.DictReader(file)
                if reader.fieldnames != RAW_FIELDS:
                    raise ValueError(f'Schéma CSV incompatible : {fpath}')
                for row in reader:
                    raw_csv.writerow([row[field] for field in RAW_FIELDS])
                    key=(row['scope'],row['target'],row['metric'],row['unit'])
                    try:
                        v=float(row['value'])
                    except ValueError:
                        continue
                    per_run[key].put(v)
            total_runs+=1
            for key,stat in sorted(per_run.items()):
                red_csv.writerow(['run',done['run_id'],done['attempt'],*key,*stat.to_fields()])
                overall[key].put(stat.mean)
        for key,stat in sorted(overall.items()):
            red_csv.writerow(['overall','ALL','',*key,*stat.to_fields()])
        fsync_and_replace(raw_file,raw)
        fsync_and_replace(red_file,reduced)
    print(f'  Fichiers CSV synchronisés : {total_runs} répétitions validées')


def main():
    parser=argparse.ArgumentParser()
    sp=parser.add_subparsers(dest='action',required=True)
    init=sp.add_parser('init');init.add_argument('--results',required=True)
    init.add_argument('--interval',required=True,type=float)
    init.add_argument('command',nargs=argparse.REMAINDER)
    commit=sp.add_parser('commit');commit.add_argument('--results',required=True)
    commit.add_argument('--run',type=int,required=True)
    commit.add_argument('--attempt',type=int,required=True)
    commit.add_argument('--allow-nonzero',type=int,default=0)
    rebuild=sp.add_parser('rebuild');rebuild.add_argument('--results',required=True)
    args=parser.parse_args()
    {'init':do_init,'commit':do_commit,'rebuild':do_rebuild}[args.action](args)

if __name__=='__main__':
    try: main()
    except (ValueError,OSError,KeyError,json.JSONDecodeError) as e:
        sys.exit(f'ERREUR : {e}')
