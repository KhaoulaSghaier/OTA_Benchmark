#!/usr/bin/env python3
"""Charge synthétique CPU/RAM variable et E/S modérées, avec graine reproductible (90 s)."""
import argparse
import multiprocessing as mp
import os
from pathlib import Path
import random
import tempfile
import time


def busy_worker(stop, worker_id, seed):
    rng = random.Random(seed + worker_id * 10007)
    accumulator = 0x12345678
    while not stop.is_set():
        duty = rng.uniform(.08,.95)
        cycle_end = time.monotonic() + 1.0
        busy_end = time.monotonic() + duty
        while time.monotonic() < busy_end and not stop.is_set():
            accumulator = (accumulator*1664525+1013904223) & 0xffffffff
            accumulator ^= accumulator >> 13
        remaining = cycle_end-time.monotonic()
        if remaining > 0:
            stop.wait(remaining)
    # Afficher le résultat final du calcul pour documenter la charge réalisée.
    print(f'Processus {worker_id} : somme de contrôle={accumulator}',flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--duration',type=float,default=90.,help='durée en secondes ; défaut : 90')
    ap.add_argument('--workers',type=int,default=3,help='nombre de processus CPU ; défaut : 3')
    ap.add_argument('--max-mem-mib',type=int,default=160,help='limite de RAM ; défaut : 160 Mio')
    ap.add_argument('--phase',type=float,default=4,help='durée de chaque phase mémoire/E/S en secondes')
    ap.add_argument('--io-mib',type=int,default=2,help='quantité de données temporaires écrites par phase, en Mio')
    ap.add_argument('--seed',type=int,default=20261013)
    args = ap.parse_args()
    if args.duration<=0 or args.phase<=0 or args.workers<1 or args.workers>64 or args.max_mem_mib<8 or args.io_mib<0:
        ap.error('paramètres incorrects : durée, phase, processus, mémoire ou E/S')
    count = min(args.workers,os.cpu_count() or 1)
    print(f'Charge synthétique : durée={args.duration} s, processus={count}, '
          f'RAM <= {args.max_mem_mib} Mio, graine={args.seed}',flush=True)
    rng = random.Random(args.seed)
    stop = mp.Event()
    workers = [mp.Process(target=busy_worker,args=(stop,k,args.seed)) for k in range(count)]
    for p in workers:
        p.start()
    tstart=time.monotonic()
    next_phase=tstart
    buff=bytearray()
    try:
        with tempfile.TemporaryDirectory(prefix='tcu-example-') as tmp:
            i=0
            while time.monotonic()-tstart < args.duration:
                now=time.monotonic()
                if now < next_phase:
                    time.sleep(min(.05,next_phase-now,args.duration-(now-tstart)))
                    continue
                # Limiter la mémoire allouée sur les anciens Raspberry Pi 1 B/B+.
                try:
                    available_mib = os.sysconf('SC_AVPHYS_PAGES') * os.sysconf('SC_PAGE_SIZE') // (1024*1024)
                except (ValueError,OSError):
                    available_mib = args.max_mem_mib * 4
                mem_cap = min(args.max_mem_mib, max(8, int(available_mib * .25)))
                mib = rng.randint(8,mem_cap)
                buff = bytearray(mib*1024*1024)
                for j in range(0,len(buff),4096):
                    buff[j] = (j//4096+i)&255
                if args.io_mib:
                    path=Path(tmp)/'sample.bin'
                    # Limiter les écritures sur les cartes microSD des Raspberry Pi.
                    data=bytes((n+i) % 256 for n in range(8192))
                    with path.open('wb') as f:
                        for _ in range(args.io_mib*128):
                            f.write(data)
                        f.flush()
                        os.fsync(f.fileno())
                    with path.open('rb') as f:
                        while f.read(1024*1024):
                            pass
                i+=1
                print(f'phase={i} durée={now-tstart:.1f} s mémoire_allouée={mib} Mio',flush=True)
                next_phase+=args.phase
    finally:
        stop.set()
        for p in workers:
            p.join(timeout=2)
            if p.is_alive():
                p.terminate();p.join(timeout=1)
        del buff
    print(f'Terminé en {time.monotonic()-tstart:.3f} s',flush=True)

if __name__=='__main__':
    main()
