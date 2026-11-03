#!/usr/bin/env bash
set -Eeuo pipefail

# ============== PARAMÈTRES À MODIFIER ==============
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ -n "${PROGRAM_CMD:-}" ]]; then
  read -r -a PROGRAM <<< "$PROGRAM_CMD"   # commande personnalisée via PROGRAM_CMD
else
  PROGRAM=(python3 "$SCRIPT_DIR/example_workload.py" --duration 90)
fi
REPETITIONS="${REPETITIONS:-5}"             # Nombre de répétitions complètes souhaitées
SAMPLE_INTERVAL="${SAMPLE_INTERVAL:-1}"      # Secondes entre échantillons ; valeur par défaut : 1
RESULTS_DIR="${RESULTS_DIR:-$SCRIPT_DIR/results}"
ACCEPT_NONZERO="${ACCEPT_NONZERO:-0}"        # 0 : une exécution échouée ne compte PAS comme terminée
COLLECT_PSS="${COLLECT_PSS:-1}"             # 1 : mesure PSS/USS via /proc (plus coûteuse)
AUTO_GRAPHS="${AUTO_GRAPHS:-0}"              # 1 : produire automatiquement les graphiques
GRAPH_DPI="${GRAPH_DPI:-110}"               # Résolution des graphiques (points/pouce)
GRAPH_FORMAT="${GRAPH_FORMAT:-png}"         # png, svg ou pdf
GRAPH_MAX_PLOTS="${GRAPH_MAX_PLOTS:-0}"     # 0 : toutes les figures ; N : limite de test
# =============================================================

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  cat <<'EOF'
Modifiez PROGRAM=(...), REPETITIONS et SAMPLE_INTERVAL en tête de ce script.
Vous pouvez remplacer temporairement REPETITIONS, SAMPLE_INTERVAL, RESULTS_DIR,
ACCEPT_NONZERO et COLLECT_PSS par des variables d'environnement.
Pour exécuter un autre programme, utilisez un tableau Bash :
PROGRAM=(/chemin/vers/programme "argument avec espaces").
Exemple : REPETITIONS=3 SAMPLE_INTERVAL=0.5 ./run_experiments.sh
Par défaut, les graphiques sont créés automatiquement à la fin des répétitions.
Pour les régénérer sans refaire les expériences : ./run_experiments.sh --graphiques
Pour désactiver l'analyse automatique : AUTO_GRAPHS=0 ./run_experiments.sh
Pour un essai rapide (six figures) : GRAPH_MAX_PLOTS=6 ./run_experiments.sh
N'utilisez jamais le même RESULTS_DIR pour des programmes ou des intervalles différents.
EOF
  exit 0
fi

command -v flock >/dev/null || { echo 'ERREUR : flock introuvable (installez util-linux)' >&2; exit 2; }
command -v python3 >/dev/null || { echo 'ERREUR : python3 introuvable' >&2; exit 2; }
python3 -c 'import psutil; print("psutil", psutil.__version__)' || {
  echo 'Installez les dépendances : sudo apt install python3-psutil python3-matplotlib python3-numpy' >&2
  exit 2
}
[[ "$REPETITIONS" =~ ^[1-9][0-9]*$ ]] || { echo 'REPETITIONS doit être supérieur ou égal à 1' >&2; exit 2; }
[[ "$ACCEPT_NONZERO" == 0 || "$ACCEPT_NONZERO" == 1 ]] || exit 2
[[ "$COLLECT_PSS" == 0 || "$COLLECT_PSS" == 1 ]] || exit 2
[[ "$AUTO_GRAPHS" == 0 || "$AUTO_GRAPHS" == 1 ]] || { echo 'ERREUR : AUTO_GRAPHS doit être 0 ou 1' >&2; exit 2; }
[[ "$GRAPH_FORMAT" == png || "$GRAPH_FORMAT" == svg || "$GRAPH_FORMAT" == pdf ]] || { echo 'ERREUR : GRAPH_FORMAT doit être png, svg ou pdf' >&2; exit 2; }
[[ "$GRAPH_DPI" =~ ^[1-9][0-9]*$ ]] || { echo 'ERREUR : GRAPH_DPI doit être un entier strictement positif' >&2; exit 2; }
[[ "$GRAPH_MAX_PLOTS" =~ ^[0-9]+$ ]] || { echo 'ERREUR : GRAPH_MAX_PLOTS doit être un entier positif ou nul' >&2; exit 2; }
python3 - "$SAMPLE_INTERVAL" <<'PY'
import sys
try: valid = float(sys.argv[1]) >= 0.05 and float(sys.argv[1]) <= 3600
except (ValueError, OverflowError): valid = False
if not valid:
    sys.exit('SAMPLE_INTERVAL doit être compris entre 0,05 et 3600 secondes')
PY

mkdir -p "$RESULTS_DIR/runs" "$RESULTS_DIR/data" "$RESULTS_DIR/graphs"
exec 9>"$RESULTS_DIR/.experiment.lock"
flock -n 9 || { echo 'Le dossier des résultats est verrouillé par une autre expérience.' >&2; exit 3; }

# L'analyse peut être relancée à tout moment, sans modifier les données de mesure.
generer_graphiques() {
  echo '[ANALYSE] Vérification de matplotlib...'
  if ! python3 -c 'import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot' >/dev/null 2>&1; then
    echo '[ERREUR] Impossible de charger matplotlib avec ce Python.' >&2
    echo 'Installez-le avec : sudo apt install python3-matplotlib python3-numpy' >&2
    echo "Puis relancez : $0 --graphiques" >&2
    return 8
  fi
  echo '[ANALYSE] Construction des graphiques : moyennes et écarts-types...'
  if ! python3 "$SCRIPT_DIR/analyze.py" \
       --results "$RESULTS_DIR" --dpi "$GRAPH_DPI" --format "$GRAPH_FORMAT" --max-plots "$GRAPH_MAX_PLOTS"; then
    echo '[ERREUR] Les graphiques n’ont pas pu être générés.' >&2
    echo "Les résultats CSV restent disponibles. Réessayez : $0 --graphiques" >&2
    return 9
  fi
  echo "[OK] Graphiques disponibles dans : $RESULTS_DIR/graphs"
}

if [[ "${1:-}" == '--graphiques' || "${1:-}" == '--graphs' || "${1:-}" == '--analyse' ]]; then
  if [[ ! -f "$RESULTS_DIR/experiment.json" ]]; then
    echo "[ERREUR] Aucun résultat expérimental dans $RESULTS_DIR" >&2
    exit 6
  fi
  python3 "$SCRIPT_DIR/aggregate.py" rebuild --results "$RESULTS_DIR"
  generer_graphiques
  exit $?
fi
if [[ $# -gt 0 ]]; then
  echo "[ERREUR] Option inconnue : $1. Consultez --help." >&2
  exit 2
fi

python3 "$SCRIPT_DIR/aggregate.py" init --results "$RESULTS_DIR" --interval "$SAMPLE_INTERVAL" -- "${PROGRAM[@]}"

finished=0
for ((run=1; run<=REPETITIONS; run++)); do
  printf -v run_name 'run_%04d' "$run"
  run_dir="$RESULTS_DIR/runs/$run_name"
  mkdir -p "$run_dir"
  if [[ -f "$run_dir/done.json" ]]; then
    echo "[IGNORÉE] $run_name déjà terminée"
    ((finished+=1))
    continue
  fi
  attempt=1
  while [[ -e "$run_dir/attempt_$(printf '%03d' "$attempt")" ]]; do
    ((attempt+=1))
  done
  printf -v attempt_name 'attempt_%03d' "$attempt"
  attempt_dir="$run_dir/$attempt_name"
  mkdir -p "$attempt_dir"
  echo "[EXÉCUTION] $run_name / $attempt_name / échantillonnage toutes les ${SAMPLE_INTERVAL} s"
  set +e
  python3 "$SCRIPT_DIR/collect.py" \
    --output "$attempt_dir" --run "$run" --attempt "$attempt" \
    --interval "$SAMPLE_INTERVAL" --collect-pss "$COLLECT_PSS" \
    -- "${PROGRAM[@]}"
  status=$?
  set -e
  if [[ "$status" -ne 0 && "$ACCEPT_NONZERO" -ne 1 ]]; then
    echo "[ERREUR] Échec de $run_name (code du programme/collecteur : $status) ; tentative incomplète conservée." >&2
    python3 "$SCRIPT_DIR/aggregate.py" rebuild --results "$RESULTS_DIR"
    exit "$status"
  fi
  if [[ ! -s "$attempt_dir/samples.csv" || ! -f "$attempt_dir/run.json" ]]; then
    echo '[ERREUR] Tentative incomplète (fichiers de résultats absents). Elle sera relancée à la prochaine exécution.' >&2
    exit 5
  fi
  # Le marqueur de fin constitue la validation officielle de la répétition.
  python3 "$SCRIPT_DIR/aggregate.py" commit --results "$RESULTS_DIR" \
     --run "$run" --attempt "$attempt" --allow-nonzero "$ACCEPT_NONZERO"
  ((finished+=1))
  # Reconstruire atomiquement les CSV à partir des répétitions validées.
  python3 "$SCRIPT_DIR/aggregate.py" rebuild --results "$RESULTS_DIR"
done
python3 "$SCRIPT_DIR/aggregate.py" rebuild --results "$RESULTS_DIR"
echo "[OK] $finished/$REPETITIONS répétitions terminées."
echo "CSV brut :     $RESULTS_DIR/data/raw_samples.csv"
echo "CSV résumé :   $RESULTS_DIR/data/reduced_means.csv"
echo "Journaux :    $RESULTS_DIR/runs"
if [[ "$AUTO_GRAPHS" == 1 ]]; then
  generer_graphiques
else
  echo "Graphiques non générés (AUTO_GRAPHS=0). Pour les créer : $0 --graphiques"
fi
