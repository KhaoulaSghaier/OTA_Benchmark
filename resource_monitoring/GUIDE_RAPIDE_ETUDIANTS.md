# Guide rapide pour les étudiants — Mesures sur Raspberry Pi

**Objectif :** exécuter 30 fois un programme, enregistrer les ressources utilisées et produire des graphiques avec moyennes et écarts-types.

### Installer

```bash
sudo apt update
sudo apt install python3 python3-psutil python3-numpy python3-matplotlib util-linux
```

### Configurer

Ouvrir `run_experiments.sh` et modifier au début :

```bash
PROGRAM=(python3 "$SCRIPT_DIR/example_workload.py" --duration 90)
REPETITIONS="${REPETITIONS:-30}"
SAMPLE_INTERVAL="${SAMPLE_INTERVAL:-1}"
RESULTS_DIR="${RESULTS_DIR:-$SCRIPT_DIR/results}"
```

Par défaut, le programme d'exemple fait varier la charge CPU et RAM pendant **90 secondes**. Remplacer `PROGRAM=(...)` pour mesurer un autre programme. Une campagne utilise un seul jeu de paramètres : **ne pas réutiliser le même dossier de résultats après une modification du programme ou de la période de mesure**.

### Lancer les répétitions

```bash
chmod +x run_experiments.sh
./run_experiments.sh
```

### Reprendre après une coupure

Relancer **la même commande**. Les répétitions complètes sont conservées ; seule la répétition interrompue recommence depuis le début. Après un arrêt brutal, vérifier l'absence d'un ancien programme encore en cours d'exécution.

### Graphiques : génération automatique

Les graphiques sont maintenant **créés automatiquement** après les répétitions par
`./run_experiments.sh`. Ils sont enregistrés dans `results/graphs/`.

Pour **créer ou recréer les graphiques sans refaire les expériences** :

```bash
./run_experiments.sh --graphiques
```

Cela fonctionne aussi avec les données obtenues avec la version précédente du paquet.
Vous pouvez lancer directement l'analyse :

```bash
python3 analyze.py --results ./results
```

Chaque métrique disponible produit un graphique par répétition (moyenne et écart-type
temporel) et un bilan global (moyenne ± écart-type entre répétitions).
Pour limiter le nombre de figures lors d’un essai :

```bash
GRAPH_MAX_PLOTS=8 ./run_experiments.sh --graphiques
```

Si aucun graphique n'apparaît, vérifiez l'installation de `python3-matplotlib`,
l'existence de répétitions terminées (`results/runs/run_*/done.json`) et les
messages d'erreur affichés dans le terminal.

Les principaux fichiers sont :

- `results/data/raw_samples.csv` : mesures brutes à chaque instant.
- `results/data/reduced_means.csv` : moyennes, écarts-types et résultats par répétition.
- `results/runs/` : journaux, fichiers individuels et marqueurs de fin.
- `results/graphs/` : figures organisées par catégorie de ressource.
- `results/graphs/plot_index.csv` : liste de toutes les figures produites et de leurs chemins.

**Interprétation :** les barres d'erreur sur chaque répétition sont les écarts-types temporels ; la légende indique l'écart-type entre les moyennes des répétitions. Les mesures système (réseau, disques, interruptions) ne sont pas toutes imputables au programme. La consommation électrique réelle d'un Raspberry Pi exige normalement un appareil de mesure externe.

Pour les précautions scientifiques, lire `README.md`.
