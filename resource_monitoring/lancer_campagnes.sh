#!/usr/bin/env bash
# =============================================================================
#  CAMPAGNES DE MESURE — chaque algorithme, chaque étape, SÉPARÉMENT,
#  avec le moniteur de ressources de David (run_experiments.sh)
# =============================================================================
#
#  Lancer (Linux, WSL ou Raspberry Pi), depuis ce dossier.
#  Sous WSL, copier d'abord le projet dans le dossier Linux (~/) : écrire des milliers de
#  chunks dans /mnt/c (disque Windows) est beaucoup plus lent.
#     chmod +x run_experiments.sh lancer_campagnes.sh
#     QUICK=1 REPETITIONS=1 ./lancer_campagnes.sh          # essai rapide (4 MB, 64 KB, 10 entrées)
#     ./lancer_campagnes.sh                                # toutes les combinaisons du document
#     ETAPES="chiffrement dechiffrement" CHIFFREMENTS="aes128" ./lancer_campagnes.sh
#
#  Une CAMPAGNE = un programme + un jeu de paramètres, surveillé REPETITIONS fois
#  par run_experiments.sh (le guide du moniteur demande un dossier par campagne).
#  Résultats : resultats/<etape>/<algo>/<paramètres>/
#                (data/raw_samples.csv, data/reduced_means.csv, runs/, graphs/)
#  La dernière ligne de chaque stdout.log (« RESULTAT {...} ») donne aussi les
#  mesures propres à la brique : temps par opération, tailles, débit.
#
#  Étapes (ETAPES) et leurs dépendances :
#     chiffrement             OEM   -> crée donnees/oem/chiffres/ (dossier des chiffrés)
#     dechiffrement           TCU   <- dossier des chiffrés + CEK
#     digest                  OEM   <- dossier des chiffrés (de DIGEST_SUR)
#     verification_digest     TCU   <- dossier des chiffrés + digest
#     signature               OEM   -> manifeste signé (10 / 50 / 100 entrées)
#     verification_signature  TCU   <- manifeste signé + clé publique du véhicule
#  Quand une étape TCU a besoin d'un fichier, l'étape OEM correspondante est
#  d'abord exécutée UNE fois, hors mesure.
#
#  Variables (toutes facultatives) :
#     REPETITIONS=5  SAMPLE_INTERVAL=0.1
#     AUTO_GRAPHS=0         1 = graphiques du moniteur après chaque campagne (LENT : ~200 figures
#                           par campagne). Sinon, plus tard : ./run_experiments.sh --graphiques
#                           avec RESULTS_DIR=resultats/<campagne>
#     PAQUETS="1 4 16 64"  CHUNKS="4 16 64 256"  ENTREES="10 50 100"
#     CHIFFREMENTS="aes128 aes256 chacha20"  DIGESTS="merkle merkle_racine chaine flat"
#                           (merkle = separate proofs ; merkle_racine = root only)
#     SIGNATURES="ecdsa_p256 ed25519 rsa_3072"  DIGEST_SUR=aes128
#     REPETER=1             opérations par exécution (chiffrement, digest)
#     REPETER_SIGNATURE=1000 signatures / vérifications par exécution (une seule dure ~0,05 ms)
#     PYTHON=python3
# =============================================================================
set -Eeuo pipefail
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
RACINE="$(cd -- "$DIR/.." && pwd)"
[[ "$RACINE" == *" "* ]] && { echo "ERREUR : le chemin du projet contient un espace ($RACINE) ; PROGRAM_CMD ne le supporte pas." >&2; exit 2; }

PY="${PYTHON:-python3}"
ETAPES="${ETAPES:-chiffrement dechiffrement digest verification_digest signature verification_signature}"
CHIFFREMENTS="${CHIFFREMENTS:-aes128 aes256 chacha20}"
DIGESTS="${DIGESTS:-merkle merkle_racine chaine flat}"
SIGNATURES="${SIGNATURES:-ecdsa_p256 ed25519 rsa_3072}"
PAQUETS="${PAQUETS:-1 4 16 64}"
CHUNKS="${CHUNKS:-4 16 64 256}"
ENTREES="${ENTREES:-10 50 100}"
DIGEST_SUR="${DIGEST_SUR:-aes128}"
REPETER="${REPETER:-1}"
REPETER_SIGNATURE="${REPETER_SIGNATURE:-1000}"
if [[ "${QUICK:-0}" == 1 ]]; then PAQUETS="4"; CHUNKS="64"; ENTREES="10"; fi
export REPETITIONS="${REPETITIONS:-5}" SAMPLE_INTERVAL="${SAMPLE_INTERVAL:-0.1}" AUTO_GRAPHS="${AUTO_GRAPHS:-0}"
RESULTATS="${RESULTATS:-$DIR/resultats}"
DONNEES="${OTA_DONNEES:-$RACINE/donnees}"

dossier_chiff() { case "$1" in aes128) echo Aes128;; aes256) echo Aes256;; chacha20) echo Chacha20Poly1305;; esac; }
dossier_dig()   { case "$1" in merkle) echo MerkleTree;; merkle_racine) echo MerkleTreeRootOnly;; chaine) echo ChaineHash;; flat) echo FlatHashList;; esac; }
suffixe_dig()   { case "$1" in merkle) echo merkle;; merkle_racine) echo merkle_racine;; chaine) echo chaine;; flat) echo flat;; esac; }
dossier_sig()   { case "$1" in ecdsa_p256) echo EcdsaP256;; ed25519) echo Ed25519;; rsa_3072) echo Rsa3072;; esac; }
veut()          { [[ " $ETAPES " == *" $1 "* ]]; }

prog_chiff()  { echo "$RACINE/OEM/Chiffrement/$(dossier_chiff "$1")/chiffrement.py"; }
prog_dechif() { echo "$RACINE/TCU/Dechiffrement/$(dossier_chiff "$1")/dechiffrement.py"; }
prog_dig()    { echo "$RACINE/OEM/Hash/$(dossier_dig "$1")/construction_$(suffixe_dig "$1").py"; }
prog_vdig()   { echo "$RACINE/TCU/Verification_hash/$(dossier_dig "$1")/verification_$(suffixe_dig "$1").py"; }
prog_sig()    { echo "$RACINE/OEM/Signature/$(dossier_sig "$1")/signature.py"; }
prog_vsig()   { echo "$RACINE/TCU/Verification_signature/$(dossier_sig "$1")/verification_signature.py"; }

N_CAMPAGNES=0
campagne() {   # campagne <nom du dossier de résultats> <commande...>
  local nom="$1"; shift
  N_CAMPAGNES=$((N_CAMPAGNES + 1))
  echo; echo "################ $nom ################"
  PROGRAM_CMD="$*" RESULTS_DIR="$RESULTATS/$nom" "$DIR/run_experiments.sh"
}
preparer() {   # exécute une étape OEM une fois, hors mesure, si son fichier manque
  local fichier="$1"; shift
  [[ -f "$fichier" ]] || { echo "[préparation hors mesure] $*"; "$@" > /dev/null; }
}

# ------------------------------------------------------------------ chiffrement / déchiffrement
for ch in $CHIFFREMENTS; do for p in $PAQUETS; do for c in $CHUNKS; do
  combo="${p}MB_${c}KB"
  veut chiffrement && campagne "oem_chiffrement/$ch/$combo" \
      "$PY" "$(prog_chiff "$ch")" --paquet "$p" --chunk "$c" --repeter "$REPETER"
  if veut dechiffrement; then
    preparer "$DONNEES/oem/chiffres/$ch/$combo/entete.json" "$PY" "$(prog_chiff "$ch")" --paquet "$p" --chunk "$c"
    campagne "tcu_dechiffrement/$ch/$combo" \
        "$PY" "$(prog_dechif "$ch")" --paquet "$p" --chunk "$c" --repeter "$REPETER"
  fi
done; done; done

# ------------------------------------------------------------------ digest / vérification du digest
if veut digest || veut verification_digest; then
  for dg in $DIGESTS; do for p in $PAQUETS; do for c in $CHUNKS; do
    combo="${p}MB_${c}KB"
    preparer "$DONNEES/oem/chiffres/$DIGEST_SUR/$combo/entete.json" \
        "$PY" "$(prog_chiff "$DIGEST_SUR")" --paquet "$p" --chunk "$c"
    veut digest && campagne "oem_digest/$dg/$combo" \
        "$PY" "$(prog_dig "$dg")" --chiffrement "$DIGEST_SUR" --paquet "$p" --chunk "$c" --repeter "$REPETER"
    if veut verification_digest; then
      preparer "$DONNEES/oem/digest/$dg/$DIGEST_SUR/$combo/digest.json" \
          "$PY" "$(prog_dig "$dg")" --chiffrement "$DIGEST_SUR" --paquet "$p" --chunk "$c"
      campagne "tcu_verification_digest/$dg/$combo" \
          "$PY" "$(prog_vdig "$dg")" --chiffrement "$DIGEST_SUR" --paquet "$p" --chunk "$c" --repeter "$REPETER"
    fi
  done; done; done
fi

# ------------------------------------------------------------------ signature / vérification
for sg in $SIGNATURES; do for n in $ENTREES; do
  veut signature && campagne "oem_signature/$sg/${n}entrees" \
      "$PY" "$(prog_sig "$sg")" --entrees "$n" --repeter "$REPETER_SIGNATURE"
  if veut verification_signature; then
    preparer "$DONNEES/oem/manifestes/$sg/${n}entrees/manifeste.sig" "$PY" "$(prog_sig "$sg")" --entrees "$n"
    campagne "tcu_verification_signature/$sg/${n}entrees" \
        "$PY" "$(prog_vsig "$sg")" --entrees "$n" --repeter "$REPETER_SIGNATURE"
  fi
done; done

echo; echo "[OK] $N_CAMPAGNES campagnes terminées. Résultats dans : $RESULTATS/"
