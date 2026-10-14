#!/usr/bin/env python3
"""Tracer toutes les métriques : moyennes et écarts-types, par répétition et globalement."""
import argparse
import csv
from collections import defaultdict
import math
from pathlib import Path
import re
import sys


def slug(s):
    return re.sub(r'[^a-zA-Z0-9_.-]+','_',s).strip('_')[:110] or 'sans_nom'


# Catégories et noms destinés aux étudiants : les identifiants CSV restent stables.
CATEGORIES = {
    'cpu_core': 'Processeur par cœur',
    'cpu_system': 'Processeur : ensemble de la machine',
    'process_last_core': 'Threads : dernier cœur observé',
    'process_tree': 'Programme et processus descendants',
    'memory': 'Mémoire vive', 'swap': 'Mémoire d’échange',
    'memory_clock': 'Fréquence du contrôleur mémoire',
    'disk': 'Disques : entrées/sorties', 'storage': 'Espace de stockage',
    'network': 'Réseau', 'thermal': 'Température',
    'kernel': 'Noyau', 'interrupt_core': 'Interruptions par cœur',
    'softirq_core': 'Interruptions logicielles par cœur',
    'firmware_clock': 'Fréquences du micrologiciel',
    'powercap': 'Puissance', 'firmware': 'État du micrologiciel',
    'vmstat': 'Mémoire virtuelle', 'execution': 'Temps et bilan d’exécution',
    'monitor': 'Instrumentation du moniteur', 'system': 'Système',
}

METRIQUES = {
    'temperature_c': 'Température', 'frequency_mhz': 'Fréquence mesurée',
    'frequency_max_mhz': 'Fréquence maximale autorisée',
    'busy_pct': 'CPU occupé', 'used_pct': 'Taux d’utilisation',
    'user_pct': 'CPU : mode utilisateur', 'nice_pct': 'CPU : priorité ajustée',
    'system_pct': 'CPU : mode noyau', 'idle_pct': 'CPU : inactivité',
    'iowait_pct': 'CPU : attente des E/S', 'irq_pct': 'CPU : interruptions',
    'softirq_pct': 'CPU : interruptions logicielles',
    'steal_pct': 'CPU : temps volé',
    'rss_bytes': 'Mémoire résidente (RSS)',
    'vms_bytes': 'Mémoire virtuelle réservée (VMS)',
    'uss_bytes': 'Mémoire privée (USS)', 'pss_bytes': 'Mémoire proportionnelle (PSS)',
    'total_bytes': 'Capacité totale', 'available_bytes': 'Mémoire disponible',
    'used_bytes': 'Mémoire utilisée', 'free_bytes': 'Mémoire libre',
    'cached_bytes': 'Mémoire cache', 'buffers_bytes': 'Tampons mémoire',
    'shared_bytes': 'Mémoire partagée', 'active_bytes': 'Mémoire active',
    'inactive_bytes': 'Mémoire inactive',
    'threads': 'Nombre de threads', 'processes': 'Nombre de processus',
    'fds': 'Descripteurs de fichiers ouverts',
    'cpu_total_pct_one_cpu': 'Utilisation CPU (base : un cœur)',
    'cpu_total_pct_machine': 'Utilisation CPU (base : machine entière)',
    'thread_cpu_pct_estimate': 'CPU du thread estimé sur son dernier cœur',
    'thread_count_snapshot': 'Threads observés sur leur dernier cœur',
    'load_1m': 'Charge système sur 1 minute',
    'load_5m': 'Charge système sur 5 minutes',
    'load_15m': 'Charge système sur 15 minutes',
    'running_tasks': 'Processus présents sur le système',
    'read_bytes_per_s': 'Débit de lecture',
    'write_bytes_per_s': 'Débit d’écriture',
    'read_count_per_s': 'Opérations de lecture par seconde',
    'write_count_per_s': 'Opérations d’écriture par seconde',
    'read_time_per_s': 'Durée cumulée des lectures par seconde',
    'write_time_per_s': 'Durée cumulée des écritures par seconde',
    'busy_time_per_s': 'Temps d’activité du disque par seconde',
    'bytes_sent_per_s': 'Débit réseau sortant',
    'bytes_recv_per_s': 'Débit réseau entrant',
    'packets_sent_per_s': 'Paquets sortants par seconde',
    'packets_recv_per_s': 'Paquets entrants par seconde',
    'errin_per_s': 'Erreurs réseau entrantes par seconde',
    'errout_per_s': 'Erreurs réseau sortantes par seconde',
    'dropin_per_s': 'Paquets entrants abandonnés par seconde',
    'dropout_per_s': 'Paquets sortants abandonnés par seconde',
    'ctx_switches_per_s': 'Changements de contexte par seconde',
    'interrupts_per_s': 'Interruptions matérielles par seconde',
    'soft_interrupts_per_s': 'Interruptions logicielles par seconde',
    'syscalls_per_s': 'Appels système par seconde',
    'power_w': 'Puissance estimée',
    'undervoltage_now': 'Sous-tension actuelle',
    'undervoltage_past': 'Sous-tension détectée auparavant',
    'freq_capped_now': 'Fréquence limitée actuellement',
    'freq_capped_past': 'Fréquence limitée auparavant',
    'throttled_now': 'Limitation thermique actuelle',
    'throttled_past': 'Limitation thermique détectée auparavant',
    'soft_temp_limit_now': 'Seuil thermique logiciel actuel',
    'soft_temp_limit_past': 'Seuil thermique logiciel atteint auparavant',
    'wall_s': 'Durée réelle (temps écoulé)',
    'user_s': 'Temps CPU utilisateur total',
    'sys_s': 'Temps CPU système total',
    'max_rss_kib': 'Mémoire résidente maximale',
    'minor_faults': 'Défauts de page mineurs',
    'major_faults': 'Défauts de page majeurs',
    'ctx_voluntary': 'Changements de contexte volontaires',
    'ctx_involuntary': 'Changements de contexte involontaires',
    'block_input_ops': 'Entrées bloquantes',
    'block_output_ops': 'Sorties bloquantes',
    'exit_code': 'Code de sortie',
    'samples_recorded': 'Nombre d’échantillons collectés',
    'sample_collection_s': 'Temps consacré à une collecte',
}

UNITES = {
    'bytes': 'octets', 'bytes/s': 'octets/s', 'count': 'nombre',
    'count/s': 'événements/s', 'ms/s': 'ms/s', 's': 's',
    'code': 'code', 'boolean': 'indicateur (0 ou 1)',
    'CPU-%': '% d’un cœur',
}

NOMS_CIBLES = {'all': 'ensemble', 'system': 'système',
               'program': 'programme',
               'results_filesystem': 'système de fichiers des résultats'}


def nom_metrique(metric):
    if metric in METRIQUES:
        return METRIQUES[metric]
    if metric.endswith('_per_s'):
        base = metric[:-6]
        prefixes = {
            'pgfault': 'Défauts de page', 'pgmajfault': 'Défauts majeurs',
            'pgpgin': 'Pages lues', 'pgpgout': 'Pages écrites',
            'pswpin': 'Pages déplacées depuis le swap',
            'pswpout': 'Pages déplacées vers le swap',
            'oom_kill': 'Arrêts dus à un manque de mémoire',
            'pgscan_kswapd': 'Pages examinées par kswapd',
            'pgsteal_kswapd': 'Pages récupérées par kswapd',
            'allocstall': 'Attentes d’allocation mémoire',
            'minor_faults': 'Défauts de page mineurs',
            'major_faults': 'Défauts de page majeurs',
            'read_bytes': 'Octets lus', 'write_bytes': 'Octets écrits',
            'read_count': 'Lectures', 'write_count': 'Écritures',
            'ctx_voluntary': 'Changements de contexte volontaires',
            'ctx_involuntary': 'Changements de contexte involontaires',
        }
        return prefixes.get(base, base.replace('_', ' ')) + ' par seconde'
    if metric.endswith('_cpu_pct'):
        return nom_metrique(metric[:-8]) + ' — pourcentage CPU'
    return metric.replace('_', ' ')


def theme(scope, metric):
    if scope in ('cpu_core','cpu_system','process_last_core'): return '01_processeur_par_coeur'
    if scope == 'process_tree': return '02_processus_du_programme'
    if scope in ('memory','swap','memory_clock'): return '03_memoire'
    if scope in ('disk','storage'): return '04_disques_et_stockage'
    if scope == 'network': return '05_reseau'
    if scope == 'thermal': return '06_temperatures'
    if scope in ('kernel','interrupt_core','softirq_core'): return '07_interruptions_et_noyau'
    if scope == 'firmware_clock': return '08_frequences'
    if scope in ('powercap','firmware'): return '09_energie_et_limitation'
    if scope == 'vmstat': return '10_memoire_virtuelle'
    if scope == 'execution': return '11_temps_et_bilan_execution'
    return '12_systeme_et_monitoring'


def read_rows(path):
    groups = defaultdict(lambda:{'run':defaultdict(list),'overall':{}})
    with Path(path).open(newline='') as f:
        for r in csv.DictReader(f):
            key=(r['scope'],r['metric'],r['unit'])
            vals=(r['target'],r['mean'],r['stddev'])
            if r['level']=='run':
                groups[key]['run'][r['target']].append((int(r['run_id']),float(r['mean']),float(r['stddev'])))
            elif r['level']=='overall':
                groups[key]['overall'][r['target']] = (float(r['mean']),float(r['stddev']))
    return groups


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--results',default=str(Path(__file__).parent/'results'))
    parser.add_argument('--max-plots',type=int,default=0,help='0 : tous les graphiques ; pour un test, indiquer 10')
    parser.add_argument('--dpi',type=int,default=115)
    parser.add_argument('--format',choices=['png','svg','pdf'],default='png')
    parser.add_argument('--sans-global',action='store_true',help='Ne pas tracer les moyennes générales ± écarts-types')
    args=parser.parse_args()
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    data=Path(args.results)/'data'/'reduced_means.csv'
    if not data.exists():
        parser.error(f'Fichier manquant : {data}. Lancez run_experiments.sh ou aggregate.py rebuild.')
    output=Path(args.results)/'graphs'
    groups=read_rows(data)
    if not groups or not any(obj['run'] for obj in groups.values()):
        parser.error('Aucune répétition terminée avec métriques exploitables. Vérifiez les CSV et les fichiers done.json.')
    print(f'[ANALYSE] {len(groups)} groupes de métriques détectés ; sortie : {output}',flush=True)
    nplots=0
    indexrows=[]
    for (scope,metric,unit),obj in sorted(groups.items()):
        targets = sorted(obj['run'])
        if not targets:
            continue
        # Créer plusieurs figures lorsque trop de cœurs, disques ou capteurs sont présents.
        for offset in range(0,len(targets),8):
            batch=targets[offset:offset+8]
            fig,ax=plt.subplots(figsize=(11,5.7),constrained_layout=True)
            for target in batch:
                runs=sorted(obj['run'][target])
                xs=[r[0] for r in runs]
                ys=[r[1] for r in runs]
                within=[r[2] for r in runs]
                ax.errorbar(xs,ys,yerr=within,marker='o',markersize=2.8,
                            linewidth=.9,capsize=2,label=NOMS_CIBLES.get(target,target))
                overall=obj['overall'].get(target)
                if overall:
                    # Afficher la moyenne générale et son écart-type entre répétitions.
                    ax.plot([],[],linestyle='none',label=f'{NOMS_CIBLES.get(target,target)} : moyenne générale {overall[0]:.4g} ± {overall[1]:.3g}')
            ax.set(title=f'{CATEGORIES.get(scope,scope)} · {nom_metrique(metric)}',
                   xlabel='Répétition terminée (identifiant)',
                   ylabel=UNITES.get(unit, unit) or 'valeur')
            ax.grid(True,alpha=.3)
            if len(batch)<=8:
                ax.legend(fontsize=7,loc='best',frameon=False)
            folder=output/theme(scope,metric)
            folder.mkdir(parents=True,exist_ok=True)
            tag=f'{slug(scope)}__{slug(metric)}'
            if len(targets)>8:
                tag+=f'__groupe_{offset//8+1:02d}'
            filename=folder/f'{tag}__par_repetition.{args.format}'
            fig.savefig(filename,dpi=args.dpi)
            plt.close(fig)
            nplots+=1
            indexrows.append((scope,metric,unit,','.join(batch),str(filename.relative_to(output)),CATEGORIES.get(scope,scope),nom_metrique(metric),'par_repetition'))
            # Second graphique : comparaison explicite des moyennes entre répétitions.
            # Barres d'erreur : écart-type entre les moyennes des répétitions validées.
            if not args.sans_global:
                available=[(target,obj['overall'].get(target)) for target in batch]
                available=[(target,v) for target,v in available if v is not None]
                if available:
                    noms=[NOMS_CIBLES.get(target,target) for target,v in available]
                    moyennes=[v[0] for target,v in available]
                    ecarts=[max(0,v[1]) for target,v in available]
                    fig2,ax2=plt.subplots(figsize=(max(8,2+len(available)*1.15),5.5),constrained_layout=True)
                    ax2.bar(range(len(noms)),moyennes,yerr=ecarts,capsize=4)
                    ax2.set_xticks(range(len(noms)),noms,rotation=30,ha='right')
                    ax2.set(title=f'{CATEGORIES.get(scope,scope)} · {nom_metrique(metric)} · Bilan global',
                            ylabel=UNITES.get(unit, unit) or 'valeur',
                            xlabel='Capteur, interface ou cœur')
                    ax2.grid(True,axis='y',alpha=.3)
                    global_name=folder/f'{tag}__bilan_global.{args.format}'
                    fig2.savefig(global_name,dpi=args.dpi)
                    plt.close(fig2)
                    nplots+=1
                    indexrows.append((scope,metric,unit,','.join(batch),str(global_name.relative_to(output)),CATEGORIES.get(scope,scope),nom_metrique(metric),'bilan_global'))
            if len(indexrows) % 20 < (2 if not args.sans_global else 1):
                print(f'{nplots} graphiques générés...',flush=True)
            if args.max_plots and nplots>=args.max_plots:
                break
        if args.max_plots and nplots>=args.max_plots:
            break
    with (output/'plot_index.csv').open('w',newline='') as f:
        wr=csv.writer(f)
        wr.writerow(['scope','metric','unit','targets','graph','categorie_fr','metrique_fr','type_graphique'])
        wr.writerows(indexrows)
    if nplots==0:
        sys.exit('[ERREUR] Aucun graphique généré : vérifiez la présence de répétitions terminées.')
    print(f'[OK] {nplots} graphiques enregistrés dans {output}')
    print('Barres d’erreur : écart-type temporel dans chaque répétition.')
    print('Graphiques « bilan global » : moyenne ± écart-type ENTRE les répétitions.')

if __name__=='__main__':
    main()
