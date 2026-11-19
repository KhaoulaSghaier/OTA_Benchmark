#!/usr/bin/env bash
# =============================================================================
#  CAMPAGNES DE MESURE CP-ABE — BSW07, Waters11, AC17 (= FAME), FABEO
#  chaque opération SÉPARÉMENT, avec le moniteur de ressources de David
# =============================================================================
#
#  Lancer (Linux, WSL ou Raspberry Pi), depuis ce dossier, APRÈS avoir installé
#  Charm-Crypto (../installer_cpabe_linux.sh) :
#     chmod +x run_experiments.sh lancer_campagnes_cpabe.sh
#     QUICK=1 REPETITIONS=1 ./lancer_campagnes_cpabe.sh      # essai rapide (5 feuilles)
#     ./lancer_campagnes_cpabe.sh                            # 4 algos x feuilles 1 5 10 20 30
#     ALGOS_CPABE="fabeo" COURBES="BN254 SS512" ./lancer_campagnes_cpabe.sh   # FABEO seul
#     ALGOS_CPABE="ac17" COURBES="SS512 BN254" ./lancer_campagnes_cpabe.sh
#     python3 resumer_resultats.py                           # CSV avec toutes les mesures
#
#  Mesures demandées (diagramme) et où les trouver :
#     Setup, KeyGen, Encrypt, Decrypt   une campagne par opération (programmes séparés)
#     temps CPU, mémoire                moniteur : resultats/<campagne>/data/reduced_means.csv
#     temps par opération, débit        ligne RESULTAT de stdout.log (*_ms_median, debit_ops_par_s_median)
#     taille chiffré / PK / SK          ligne RESULTAT (chiffre_abe_octets, cle_publique_octets,
#                                       cle_secrete_octets ; *_fichier_octets = fichier réel)
#  Paramètre : nombre de feuilles de la politique (FEUILLES) ; la clé du véhicule a le
#  même nombre d'attributs (politique AND : toutes les feuilles servent au déchiffrement).
#
#  Campagnes (resultats/<étape>/<algo>/<paramètres>/) :
#     oem_cpabe_setup/<algo>/<courbe>
#     oem_cpabe_keygen/<algo>/<courbe>_<N>attributs
#     oem_cpabe_chiffrement/<algo>/<courbe>_<N>feuilles
#     tcu_cpabe_dechiffrement/<algo>/<courbe>_<N>feuilles
#
#  Variables (toutes facultatives) :
#     REPETITIONS=5  SAMPLE_INTERVAL=0.1  AUTO_GRAPHS=0
#     ETAPES_CPABE="setup keygen chiffrement dechiffrement"
#     ALGOS_CPABE="bsw07 waters11 ac17 fabeo"   COURBES="BN254"   FEUILLES="1 5 10 20 30"
#     REPETER_CPABE=20      opérations par exécution (une opération dure de 5 ms à 1,5 s :
#                           le moniteur échantillonne toutes les 0,1 s)
#     PYTHON=python3
#  Avant les campagnes KeyGen / Encrypt / Decrypt, les fichiers nécessaires sont
#  recréés UNE fois hors mesure, pour qu'ils viennent tous du même Setup.
# =============================================================================
set -Eeuo pipefail
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
RACINE="$(cd -- "$DIR/.." && pwd)"
[[ "$RACINE" == *" "* ]] && { echo "ERREUR : le chemin du projet contient un espace ($RACINE) ; PROGRAM_CMD ne le supporte pas." >&2; exit 2; }

PY="${PYTHON:-python3}"
ETAPES_CPABE="${ETAPES_CPABE:-setup keygen chiffrement dechiffrement}"
ALGOS_CPABE="${ALGOS_CPABE:-bsw07 waters11 ac17 fabeo}"
COURBES="${COURBES:-BN254}"
FEUILLES="${FEUILLES:-1 5 10 20 30}"
REPETER_CPABE="${REPETER_CPABE:-20}"
if [[ "${QUICK:-0}" == 1 ]]; then FEUILLES="5"; REPETER_CPABE="${REPETER_CPABE_QUICK:-5}"; fi
export REPETITIONS="${REPETITIONS:-5}" SAMPLE_INTERVAL="${SAMPLE_INTERVAL:-0.1}" AUTO_GRAPHS="${AUTO_GRAPHS:-0}"
RESULTATS="${RESULTATS:-$DIR/resultats}"

"$PY" -c "import charm.toolbox.pairinggroup" 2>/dev/null || {
  echo "ERREUR : Charm-Crypto n'est pas installé pour $PY. Lancer d'abord ../installer_cpabe_linux.sh" >&2; exit 2; }

dossier_algo() { case "$1" in bsw07) echo Bsw07;; waters11) echo Waters11;; ac17) echo Ac17;; fabeo) echo Fabeo;;
                 *) echo "algorithme CP-ABE inconnu : $1" >&2; exit 2;; esac; }
veut()         { [[ " $ETAPES_CPABE " == *" $1 "* ]]; }

N_CAMPAGNES=0
campagne() {   # campagne <nom du dossier de résultats> <commande...>
  local nom="$1"; shift
  N_CAMPAGNES=$((N_CAMPAGNES + 1))
  echo; echo "################ $nom ################"
  PROGRAM_CMD="$*" RESULTS_DIR="$RESULTATS/$nom" "$DIR/run_experiments.sh"
}
hors_mesure() { echo "[préparation hors mesure] $*"; "$@" > /dev/null; }

for algo in $ALGOS_CPABE; do
  D="$RACINE/OEM/CPABE/$(dossier_algo "$algo")"
  T="$RACINE/TCU/CPABE/$(dossier_algo "$algo")"
  for courbe in $COURBES; do
    # ---------------------------------------------------------------- Setup
    if veut setup; then
      campagne "oem_cpabe_setup/$algo/$courbe" \
          "$PY" "$D/setup.py" --courbe "$courbe" --repeter "$REPETER_CPABE"
    else
      hors_mesure "$PY" "$D/setup.py" --courbe "$courbe"
    fi
    for n in $FEUILLES; do
      # ------------------------------------------------------------ KeyGen
      if veut keygen; then
        campagne "oem_cpabe_keygen/$algo/${courbe}_${n}attributs" \
            "$PY" "$D/generation_cle.py" --courbe "$courbe" --attributs "$n" --repeter "$REPETER_CPABE"
      elif veut dechiffrement; then
        hors_mesure "$PY" "$D/generation_cle.py" --courbe "$courbe" --attributs "$n"
      fi
      # ------------------------------------------------------------ Encrypt
      if veut chiffrement; then
        campagne "oem_cpabe_chiffrement/$algo/${courbe}_${n}feuilles" \
            "$PY" "$D/chiffrement_cpabe.py" --courbe "$courbe" --feuilles "$n" --repeter "$REPETER_CPABE"
      elif veut dechiffrement; then
        hors_mesure "$PY" "$D/chiffrement_cpabe.py" --courbe "$courbe" --feuilles "$n"
      fi
      # ------------------------------------------------------------ Decrypt (véhicule autorisé)
      if veut dechiffrement; then
        campagne "tcu_cpabe_dechiffrement/$algo/${courbe}_${n}feuilles" \
            "$PY" "$T/dechiffrement_cpabe.py" --courbe "$courbe" --feuilles "$n" --repeter "$REPETER_CPABE"
      fi
    done
  done
done

echo; echo "[OK] $N_CAMPAGNES campagnes CP-ABE terminées. Résultats dans : $RESULTATS/"
echo "     Tableau de toutes les mesures : python3 $DIR/resumer_resultats.py"
