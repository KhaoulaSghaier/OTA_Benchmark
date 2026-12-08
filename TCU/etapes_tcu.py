#!/usr/bin/env python3
# =============================================================================
#  ÉTAPES CÔTÉ TCU (véhicule) — programmes lancés séparément
# =============================================================================
#
#  Chaque brique TCU devient un programme autonome, que le moniteur de ressources
#  peut surveiller seul. Chacun LIT les fichiers produits côté OEM (stockage.py) :
#
#     python TCU/Verification_signature/<Algo>/verification_signature.py --entrees 50
#     python TCU/Verification_hash/<Digest>/verification_*.py --chiffrement aes128 --paquet 4 --chunk 64
#     python TCU/Dechiffrement/<Algo>/dechiffrement.py          --paquet 4 --chunk 64
#
#  Dépendances (à produire d'abord côté OEM) :
#     déchiffrement          <- dossier des chiffrés + CEK (canal CP-ABE simulé)
#     vérification du digest <- dossier des chiffrés + digest.json + preuves.bin
#     vérification signature <- manifeste.json + manifeste.sig + clé publique du véhicule
#  Le côté TCU n'importe AUCUN fichier de OEM/ : il n'utilise que ce qu'il reçoit.
# =============================================================================

import argparse
import hashlib
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RACINE))

import stockage as S                                       # noqa: E402
from config import (NOMS_ALGO, BRIQUES_CHIFFREMENT, BRIQUES_DIGEST, BRIQUES_SIGNATURE,  # noqa: E402
                    tcu_dechiffrement, tcu_digest, tcu_signature)


# -----------------------------------------------------------------------------
#  Vérification de la signature du manifeste (première vérification du véhicule)
# -----------------------------------------------------------------------------
def verifier_signature(sig: str, n_entrees: int, version_installee: int = 0, chiff=None,
                       dig=None, p=None, c=None, repeter: int = 1) -> dict:
    M = tcu_signature(sig)
    dossier = S.dossier_manifeste(sig, S.nom_manifeste(n_entrees, chiff, dig, p, c))
    S.exiger(dossier / "manifeste.sig",
             f"python {BRIQUES_SIGNATURE[sig][0]} --entrees {n_entrees}"
             + (f" --chiffrement {chiff} --digest {dig} --paquet {p} --chunk {c}" if chiff else ""))
    S.exiger(S.fichier_cle_publique(sig), f"python {BRIQUES_SIGNATURE[sig][0]} --entrees {n_entrees}")
    pk = M.charger_cle_publique(S.fichier_cle_publique(sig).read_bytes())
    octets = (dossier / "manifeste.json").read_bytes()
    signature = (dossier / "manifeste.sig").read_bytes()
    ok, t = S.chrono(lambda: M.verifier(pk, octets, signature), repeter)
    r = {"etape": "tcu_verification_signature", "algo": M.NOM_ALGO, "n_entrees": n_entrees,
         "repetitions": len(t), "verification_us_median": 1e3 * S.mediane(t),
         "manifeste_octets": len(octets), "signature_octets": len(signature)}
    try:
        r["manifeste"] = M.verifier_manifeste(pk, octets, signature, version_installee)
        r["resultat"] = "ACCEPTÉ"
    except (M.SignatureError, M.RejeuError) as e:
        r["resultat"] = f"REJETÉ : {e}"
    return r


# -----------------------------------------------------------------------------
#  Vérification du digest (chaque chunk, AVANT déchiffrement)
# -----------------------------------------------------------------------------
def _preuves_pour(dig: str, preuves: list) -> list:
    """Merkle (separate proofs) : une liste de voisins par chunk ; Merkle root only : aucune
    preuve ; chaîne / liste : UNE valeur par chunk."""
    if dig == "merkle":
        return preuves
    if dig == "merkle_racine":
        return []
    return [x[0] for x in preuves]


def verifier_digest(dig: str, chiff: str, p: int, c: int, repeter: int = 1, racine: bytes = None,
                    n_chunks: int = None, chunks: list = None) -> dict:
    """racine, n_chunks : valeurs lues dans le manifeste VÉRIFIÉ (pipeline). Sans elles
    (étape seule), on prend celles de digest.json, comme si la signature était déjà vérifiée.
    n_chunks est le nombre ATTENDU : il ne vient jamais des chunks reçus."""
    M = tcu_digest(dig)
    src, dd = S.dossier_chiffres(chiff, p, c), S.dossier_digest(dig, chiff, p, c)
    S.exiger(src / "entete.json", f"python {BRIQUES_CHIFFREMENT[chiff][0]} --paquet {p} --chunk {c}")
    S.exiger(dd / "digest.json", f"python {BRIQUES_DIGEST[dig][0]} --chiffrement {chiff} --paquet {p} --chunk {c}")
    chunks = chunks if chunks is not None else S.lire_chunks(src)
    preuves = _preuves_pour(dig, S.lire_preuves(dd / "preuves.bin"))
    info = S.lire_json(dd / "digest.json")
    racine = racine or bytes.fromhex(info["racine"])
    n = n_chunks or info["n_chunks"]
    r = {"etape": "tcu_verification_digest", "algo": NOMS_ALGO[dig], "chiffrement": chiff,
         "paquet_MB": p, "chunk_KB": c, "n_chunks": n}
    try:
        _, t = S.chrono(lambda: M.verify_package(chunks, preuves, racine, n), repeter)
        r.update(repetitions=len(t), verification_ms_median=S.mediane(t), resultat="ACCEPTÉ")
    except M.IntegrityError as e:
        r["resultat"] = f"REJETÉ : {e}"
    return r


# -----------------------------------------------------------------------------
#  Déchiffrement (après les vérifications)
# -----------------------------------------------------------------------------
def dechiffrer(chiff: str, p: int, c: int, repeter: int = 1, entete: dict = None,
               chunks: list = None) -> dict:
    """entete : en-tête lu dans le manifeste VÉRIFIÉ (pipeline) ; sans lui, entete.json."""
    M = tcu_dechiffrement(chiff)
    src = S.dossier_chiffres(chiff, p, c)
    S.exiger(src / "entete.json", f"python {BRIQUES_CHIFFREMENT[chiff][0]} --paquet {p} --chunk {c}")
    S.exiger(S.fichier_cek(chiff, p, c), f"python {BRIQUES_CHIFFREMENT[chiff][0]} --paquet {p} --chunk {c}")
    d = S.lire_json(src / "entete.json")
    if entete:                                   # champs du manifeste signé
        d.update({k: entete[k] for k in ("nonce_prefix", "chunk_size", "n_chunks", "total_len")})
    h = S.dict_vers_entete(d)
    chunks = chunks if chunks is not None else S.lire_chunks(src)
    cek = S.fichier_cek(chiff, p, c).read_bytes()
    r = {"etape": "tcu_dechiffrement", "algo": M.NOM_ALGO, "paquet_MB": p, "chunk_KB": c,
         "n_chunks": h.n_chunks}
    try:
        clair, t = S.chrono(lambda: M.decrypt_package(cek, h, chunks), repeter)
    except M.IntegrityError as e:
        r["resultat"] = f"REJETÉ : {e}"
        return r
    sortie = S.fichier_dechiffre(chiff, p, c)
    _, t_ecr = S.chrono(lambda: S.ecrire_octets(sortie, clair))
    ref = S.dossier_firmware() / f"{p}MB.sha256"            # contrôle de test seulement
    identique = ref.exists() and ref.read_text().strip() == hashlib.sha256(clair).hexdigest()
    r.update(repetitions=len(t), dechiffrement_ms_median=S.mediane(t),
             debit_MBps=p / (S.mediane(t) / 1e3), ecriture_ms=t_ecr[0],
             identique_au_firmware=identique, resultat="ACCEPTÉ", fichier=str(sortie))
    return r


# -----------------------------------------------------------------------------
#  Programmes (lignes de commande)
# -----------------------------------------------------------------------------
def _afficher(r: dict):
    r = {k: v for k, v in r.items() if k != "manifeste"}
    for k, v in r.items():
        print(f"  {k:<24}: {v:.3f}" if isinstance(v, float) else f"  {k:<24}: {v}")
    S.resultat(r)
    if not str(r.get("resultat", "")).startswith("ACCEPTÉ"):
        sys.exit(1)


def main_dechiffrement(chiff: str):
    ap = argparse.ArgumentParser(description=f"TCU — déchiffrement {NOMS_ALGO[chiff]}")
    ap.add_argument("--paquet", type=int, default=4)
    ap.add_argument("--chunk", type=int, default=64)
    ap.add_argument("--repeter", type=int, default=1)
    a = ap.parse_args()
    print(f"TCU — déchiffrement {NOMS_ALGO[chiff]} : paquet {a.paquet} MB, chunks {a.chunk} KB")
    _afficher(dechiffrer(chiff, a.paquet, a.chunk, a.repeter))


def main_verification_digest(dig: str):
    ap = argparse.ArgumentParser(description=f"TCU — vérification {NOMS_ALGO[dig]}")
    ap.add_argument("--chiffrement", choices=sorted(BRIQUES_CHIFFREMENT), default="aes128")
    ap.add_argument("--paquet", type=int, default=4)
    ap.add_argument("--chunk", type=int, default=64)
    ap.add_argument("--repeter", type=int, default=1)
    a = ap.parse_args()
    print(f"TCU — vérification {NOMS_ALGO[dig]} sur {a.chiffrement} : paquet {a.paquet} MB, chunks {a.chunk} KB")
    _afficher(verifier_digest(dig, a.chiffrement, a.paquet, a.chunk, a.repeter))


def main_verification_signature(sig: str):
    ap = argparse.ArgumentParser(description=f"TCU — vérification de la signature {NOMS_ALGO[sig]}")
    ap.add_argument("--entrees", type=int, default=50)
    ap.add_argument("--version-installee", type=int, default=0,
                    help="version déjà installée dans le véhicule (anti-rejeu)")
    ap.add_argument("--repeter", type=int, default=1)
    ap.add_argument("--chiffrement", choices=sorted(BRIQUES_CHIFFREMENT))
    ap.add_argument("--digest", choices=sorted(BRIQUES_DIGEST))
    ap.add_argument("--paquet", type=int)
    ap.add_argument("--chunk", type=int)
    a = ap.parse_args()
    print(f"TCU — vérification {NOMS_ALGO[sig]} : manifeste de {a.entrees} entrées")
    _afficher(verifier_signature(sig, a.entrees, a.version_installee, a.chiffrement, a.digest,
                                 a.paquet, a.chunk, a.repeter))
