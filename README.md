# Monitorage expérimental des ressources — Linux et Raspberry Pi (famille B)

Ce projet permet de surveiller **un programme Linux quelconque** pendant plusieurs répétitions indépendantes. Par défaut : **30 répétitions**, avec une mesure **toutes les secondes**. Il produit des CSV bruts, des statistiques résumées, des journaux d'exécution et des graphiques en français.

Compatible avec Raspberry Pi OS, Debian, Ubuntu et d'autres Linux, sous réserve des capteurs réellement disponibles. Il n'est pas nécessaire de disposer d'un Compute Module ou d'une TCU commerciale.

## 1. Installation

```bash
sudo apt update
sudo apt install python3 python3-psutil python3-numpy python3-matplotlib util-linux
```

Évitez d'exécuter la campagne avec `sudo` : certaines métriques privilégiées seront simplement absentes. Les utilitaires `psutil` et `flock` doivent être disponibles. Le programme étudié reste librement modifiable.

## 2. Paramétrage du programme et de la campagne

Au **début du fichier** `run_experiments.sh`, vous trouverez :

```bash
PROGRAM=(python3 "$SCRIPT_DIR/example_workload.py" --duration 90)
REPETITIONS="${REPETITIONS:-30}"
SAMPLE_INTERVAL="${SAMPLE_INTERVAL:-1}"
RESULTS_DIR="${RESULTS_DIR:-$SCRIPT_DIR/results}"
ACCEPT_NONZERO="${ACCEPT_NONZERO:-0}"
COLLECT_PSS="${COLLECT_PSS:-0}"
```

- `PROGRAM` : commande à surveiller, présentée comme un **tableau Bash** ; les paramètres contenant des espaces restent correctement transmis. Exemple : `PROGRAM=("$SCRIPT_DIR/mon_programme" --taille 1000)`.
- `REPETITIONS` : nombre total de répétitions valides souhaitées ; valeur initiale **30**.
- `SAMPLE_INTERVAL` : période de mesure en secondes ; valeur initiale **1**, plage autorisée : 0,05 à 3600 s.
- `RESULTS_DIR` : dossier de résultats ; utiliser un **nouveau dossier** à chaque changement de programme, d'arguments ou d'intervalle de mesure.
- `ACCEPT_NONZERO` : laisser à `0` pour ne pas valider une exécution qui renvoie un code non nul.
- `COLLECT_PSS` : mettre à `1` pour mesurer PSS et USS si accessibles, au prix d'une surcharge supplémentaire.

Ces variables, sauf `PROGRAM`, peuvent également être remplacées ponctuellement depuis la ligne de commande.

## 3. Premier lancement

```bash
chmod +x run_experiments.sh
./run_experiments.sh
```

Pour un essai rapide, modifier temporairement `--duration 90` en `--duration 5` dans `PROGRAM`, puis lancer :

```bash
REPETITIONS=2 SAMPLE_INTERVAL=0.5 RESULTS_DIR=./essai_rapide ./run_experiments.sh
```

Attention : avec la commande d'exemple non modifiée, chaque répétition dure **environ 90 secondes**. Les durées courtes d'essai ne représentent pas une expérience scientifique complète. Le jeu de paramètres utilisé pour le test doit posséder son dossier dédié.

L'aide de la commande est disponible avec :

```bash
./run_experiments.sh --help
```

## 4. Reprise après une interruption

Si le système redémarre, si l'utilisateur interrompt l'exécution ou si une répétition échoue, relancer **exactement la même commande** avec les **mêmes paramètres** et le **même dossier de résultats** :

```bash
./run_experiments.sh
```

Les répétitions déjà validées (`done.json`) sont **ignorées**. La répétition interrompue est **reprise depuis son début** lors d'une nouvelle tentative : un processus partiellement exécuté ne peut pas reprendre à l'instruction précédente. Les tentatives incomplètes restent enregistrées, mais leurs résultats ne sont **jamais additionnés aux résultats validés**.

Un verrou `flock` interdit deux campagnes simultanées sur le même dossier. Après un arrêt brutal (coupure d'alimentation ou `kill -9`), vérifier qu'aucun processus résiduel du programme ne tourne encore avant de relancer.

Pour reconstruire les CSV **sans relancer** le programme :

```bash
python3 aggregate.py rebuild --results ./results
```

## 5. Dossiers et fichiers produits

```text
results/
├── experiment.json                  # Configuration, machine et commande
├── data/
│   ├── raw_samples.csv              # Une ligne par métrique et par instant
│   └── reduced_means.csv            # Moyennes, écarts-types, minima et maxima
├── runs/
│   ├── run_0001/
│   │   ├── done.json                 # Validation durable + signature SHA-256
│   │   └── attempt_001/
│   │       ├── samples.csv           # Mesures d'une répétition
│   │       ├── run.json              # Temps d'exécution et état de sortie
│   │       ├── stdout.log            # Sortie standard du programme
│   │       └── stderr.log            # Sortie d'erreur du programme
│   └── run_0002/...
└── graphs/
    ├── 01_processeur_par_coeur/
    ├── 02_processus_du_programme/
    ├── 03_memoire/
    ├── 04_disques_et_stockage/
    ├── 05_reseau/
    ├── 06_temperatures/
    ├── 07_interruptions_et_noyau/
    ├── 08_frequences/
    ├── 09_energie_et_limitation/
    ├── 10_memoire_virtuelle/
    ├── 11_temps_et_bilan_execution/
    ├── 12_systeme_et_monitoring/
    └── plot_index.csv               # Index avec noms des métriques en français
```

Les noms des colonnes et identifiants internes des CSV restent **en anglais** pour préserver la compatibilité des traitements automatisés :

- `raw_samples.csv` : `run_id,attempt,sample_index,timestamp_utc,elapsed_s,interval_s,scope,target,metric,unit,value`.
- `reduced_means.csv` : `level,run_id,attempt,scope,target,metric,unit,samples,mean,stddev,min,max`.
- `level=run` : moyenne d'une métrique à l'intérieur d'une répétition, avec son écart-type temporel.
- `level=overall` : moyenne des moyennes de répétition et écart-type **entre répétitions**.

Les métriques d'exécution (`scope=execution`) apparaissent une fois par répétition : `wall_s` (temps réel), `user_s` (temps CPU utilisateur), `sys_s` (temps CPU système), ainsi que les défauts de page, la mémoire résidente maximale et d'autres valeurs retournées par Linux.

## 6. Production et lecture des graphiques

**Version corrigée : la génération des graphiques est automatique** après les
répétitions (`AUTO_GRAPHS=1` par défaut). L'ancienne version n'appelait pas
l'analyse : elle affichait seulement la commande, ce qui expliquait les dossiers
vides. L'erreur est corrigée sans changer les fichiers CSV existants.

Pour **régénérer les graphiques sans refaire une seule répétition** :

```bash
./run_experiments.sh --graphiques
```

Ou, de façon indépendante :

```bash
python3 analyze.py --results ./results
```

Le mode `--graphiques` reconstruit les CSV à partir des répétitions déjà validées,
puis crée les figures. La liste des images se trouve dans
`results/graphs/plot_index.csv`. Une dépendance manquante ou un jeu de données
vide provoque un message explicite plutôt qu'un succès silencieux.

Pour désactiver la création automatique :

```bash
AUTO_GRAPHS=0 ./run_experiments.sh
```

Pour un test limité à quelques figures :

```bash
GRAPH_MAX_PLOTS=8 ./run_experiments.sh --graphiques
```

Les graphiques sont enregistrés en français dans des sous-dossiers thématiques. Pour produire seulement 10 figures :

```bash
python3 analyze.py --results ./results --max-plots 10
```

Le programme accepte aussi `--format png` (défaut), `--format svg` ou `--format pdf` ainsi que `--dpi 110`. Les graphiques sont générés sans interface graphique (`matplotlib` avec moteur `Agg`).

- Chaque métrique disponible est représentée par deux types de figures :
  `__par_repetition` (évolution d'une répétition à l'autre) et `__bilan_global`
  (moyenne et écart-type entre les répétitions validées).
- **Chaque point** représente la moyenne observée pour une répétition.
- **La barre d'erreur** indique l'écart-type des échantillons **dans cette répétition**.
- **La légende** présente la moyenne générale ± l'écart-type **des moyennes entre répétitions**.
- Les métriques comportant une seule valeur par répétition (par exemple, la durée réelle) ont un écart-type intra-répétition nul ; l'écart-type inter-répétitions reste pertinent.
- Seules les métriques effectivement disponibles sur la machine font l'objet de graphiques ; aucune valeur manquante n'est remplacée par zéro.

## 7. Métriques enregistrées et portée des mesures

| Groupe CSV (`scope`) | Mesures principales | Portée |
|---|---|---|
| `execution` | Durée réelle, temps utilisateur/système, RSS maximale, fautes de page, changements de contexte, code de sortie | Programme lancé (et enfants pris en compte par `wait4`, selon les limites du noyau) |
| `process_tree` | % CPU, RSS/VMS, PSS/USS en option, nombre de threads/processus, lectures/écritures, fautes de page, changements de contexte | Programme et descendants encore observables pendant la collecte |
| `process_last_core` | Dernier cœur observé des threads, temps CPU estimé par cœur | **Approximation** ; ce n'est pas une trace précise des migrations |
| `cpu_system`, `cpu_core` | CPU utilisateur/noyau/inactif/attente E/S, fréquences par cœur | Machine entière ou cœur désigné |
| `memory`, `swap`, `vmstat` | RAM utilisée/disponible, caches, échange, pagination, défauts de page | Machine entière |
| `disk`, `storage` | Débit d'E/S, opérations, temps d'activité, espace libre | Périphérique ou système de fichiers ; inclut d'autres programmes |
| `network` | Octets/paquets entrants et sortants, erreurs, pertes | Interface réseau entière |
| `thermal` | Température de toutes les zones et capteurs exposés | Capteurs du système réellement accessibles |
| `interrupt_core`, `softirq_core`, `kernel` | Interruptions et commutations de contexte | Système, et parfois détail par cœur |
| `firmware_clock`, `firmware` | Horloges du Raspberry Pi, limitation de fréquence, sous-tension, limites thermiques | Uniquement si `vcgencmd` et les fonctionnalités correspondantes sont disponibles |
| `memory_clock` | Fréquence du contrôleur mémoire | **Uniquement si exposée** par le pilote Linux |
| `powercap` | Puissance approximative dérivée d'un compteur d'énergie | Rarement disponible sur Raspberry Pi ; **ne remplace pas un wattmètre** |
| `monitor`, `system` | Temps consacré à la collecte, charge du système, processus présents | Mesures globales de contrôle |

### Précautions méthodologiques

1. Les statistiques des interfaces réseau et des disques, les interruptions et plusieurs capteurs sont **globales** : elles ne doivent pas être attribuées exclusivement au programme étudié.
2. Les mesures par processus suivent le processus principal et les descendants encore visibles. Des processus très courts peuvent échapper à l'échantillonnage. La somme des RSS de plusieurs processus peut compter des pages partagées plusieurs fois.
3. `process_last_core` indique le **dernier cœur constaté**, pas le parcours temporel exact des threads. Pour le détail précis des migrations, des outils de traçage (perf/eBPF, etc.) seraient nécessaires.
4. La fréquence DRAM n'est **pas nécessairement mesurable** sur Raspberry Pi ; une désignation commerciale telle que « LPDDR4-3200 » n'est pas une mesure instantanée.
5. Les flags `vcgencmd get_throttled` peuvent décrire un événement **ancien** et pas seulement l'état actuel.
6. En l'absence de compteur d'énergie matériel, la puissance électrique réelle d'un Raspberry Pi nécessite **un wattmètre externe**.
7. `monitor.sample_collection_s` représente essentiellement le temps des appels de mesure, pas toute la surcharge d'écriture. Les périodes trop courtes peuvent fortement perturber les anciennes générations de Raspberry Pi.
8. Le nombre de répétitions indépendantes est de 30 par défaut ; éviter les tâches parasites, stabiliser le mode de gestion des fréquences et la température, documenter la version du noyau, le support de stockage et la configuration logicielle.
9. Cette méthode caractérise **les ressources informatiques** d'une charge télématique simulée ; elle ne certifie ni la sécurité électrique automobile ni l'équivalence des interfaces CAN/LTE/GNSS d'une TCU commerciale.

## 8. Intégrité et reproductibilité

- Le marqueur `done.json` indique une répétition terminée et validée et stocke la signature SHA-256 du CSV associé.
- Les CSV consolidés sont reconstruits à partir des **seules répétitions validées**, avec remplacement atomique de chaque fichier. Si une panne survient entre les deux remplacements, une reconstruction ultérieure les resynchronise.
- Chaque tentative conserve ses fichiers `stdout.log`, `stderr.log` et ses métadonnées.
- Les répétitions s'enchaînent **séquentiellement**, afin d'éviter la concurrence entre deux répétitions du programme.
- Le temps entre mesures est enregistré dans `interval_s` pour caractériser les retards d'ordonnancement et les variations de période réelle.

Références techniques : [statistiques Linux des processus](https://man7.org/linux/man-pages/man5/proc_pid_io.5.html), [statistiques des disques](https://docs.kernel.org/admin-guide/iostats.html), [capteurs thermiques Linux](https://docs.kernel.org/driver-api/thermal/sysfs-api.html), [documentation psutil](https://psutil.io/api/).
