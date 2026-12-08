#!/usr/bin/env python3
# =============================================================================
#  ÉTAPES CÔTÉ OEM (constructeur) — programmes lancés séparément
# =============================================================================
#
#  Chaque brique OEM devient un programme autonome, que le moniteur de ressources
#  (resource_monitoring/run_experiments.sh) peut surveiller seul :
#
#     python OEM/Chiffrement/<Algo>/chiffrement.py   --paquet 4 --chunk 64
#     python OEM/Hash/<Digest>/construction_*.py      --chiffrement aes128 --paquet 4 --chunk 64
#     python OEM/Signature/<Algo>/signature.py        --entrees 50
#
#  Les programmes ne se parlent pas en mémoire : chacun lit les fichiers produits
#  par l'étape précédente et écrit les siens (voir stockage.py pour l'arborescence).
#  Ce fichier contient la partie « programme » commune ; les fichiers de chaque
#  brique contiennent l'algorithme lui-même.
#
#  Option --repeter K : refait l'opération K fois dans le même programme (les
#  fichiers ne sont écrits qu'une fois). Utile pour les opérations très courtes
#  (une signature dure ~0,05 ms) que le moniteur, qui mesure toutes les 0,05 à 1 s,
#  ne verrait pas autrement.
# =============================================================================

import argparse
import hashlib
import os
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RACINE))
sys.path.insert(0, str(RACINE / "OEM" / "Signature"))     # manifeste.py (format commun)

import stockage as S                                       # noqa: E402
from config import (KB, MB, CAMPAIGN_ID, VERSION, NOMS_ALGO, BRIQUES_CHIFFREMENT,   # noqa: E402
                    BRIQUES_DIGEST, oem_chiffrement, oem_digest, oem_signature)
from manifeste import construire_manifeste, serialiser    # noqa: E402


# -----------------------------------------------------------------------------
#  Firmware simulé (en clair, chez le constructeur)
# -----------------------------------------------------------------------------
def firmware(paquet_mb: int) -> bytes:
    """Firmware de paquet_mb MB : créé une fois (octets aléatoires), puis réutilisé.
    Son SHA-256 est gardé à côté, pour contrôler le déchiffrement du véhicule (test)."""
    f = S.dossier_firmware() / f"{paquet_mb}MB.bin"
    if not f.exists():
        data = os.urandom(paquet_mb * MB)
        S.ecrire_octets(f, data)
        f.with_suffix(".sha256").write_text(hashlib.sha256(data).hexdigest(), encoding="utf-8")
    return f.read_bytes()


# -----------------------------------------------------------------------------
#  ÉTAPE 1 — CHIFFREMENT -> dossier des chiffrés
# -----------------------------------------------------------------------------
def chiffrer(chiff: str, p: int, c: int, repeter: int = 1) -> dict:
    M = oem_chiffrement(chiff)
    fw = firmware(p)
    cek = M.generate_cek()
    (h, chunks), t = S.chrono(lambda: M.encrypt_package(cek, fw, c * KB, CAMPAIGN_ID, VERSION), repeter)
    dossier = S.dossier_chiffres(chiff, p, c)
    _, t_ecr = S.chrono(lambda: S.ecrire_chunks(dossier, chunks))
    S.ecrire_json(dossier / "entete.json", S.entete_vers_dict(h, M.NOM_ALGO))
    S.ecrire_octets(S.fichier_cek(chiff, p, c), cek)        # canal CP-ABE simulé
    return {"etape": "oem_chiffrement", "algo": M.NOM_ALGO, "paquet_MB": p, "chunk_KB": c,
            "n_chunks": h.n_chunks, "repetitions": len(t), "chiffrement_ms_median": S.mediane(t),
            "debit_MBps": p / (S.mediane(t) / 1e3), "ecriture_ms": t_ecr[0],
            "octets_chiffres": sum(map(len, chunks)), "dossier": str(dossier)}


# -----------------------------------------------------------------------------
#  ÉTAPE 2 — DIGEST sur les chunks CHIFFRÉS -> racine + preuves
# -----------------------------------------------------------------------------
def _construire(dig: str, M, chunks):
    """-> (racine de 32 octets, une liste de valeurs de 32 octets par chunk)."""
    if dig == "merkle":                                  # separate proofs : arbre complet + preuves
        lv = M.build_tree(chunks)
        return M.root_of(lv), M.all_proofs(lv)
    if dig == "merkle_racine":                           # root only : racine seule, aucune preuve
        return M.compute_root(chunks), []
    if dig == "chaine":
        ch = M.build_chaine(chunks)
        return M.root_of(ch), [[m] for m in M.maillons_diffuses(ch)]
    if dig == "flat":
        li = M.build_liste(chunks)
        return M.root_of(li), [[e] for e in M.empreintes_diffusees(li)]
    raise KeyError(dig)


def calculer_digest(dig: str, chiff: str, p: int, c: int, repeter: int = 1) -> dict:
    M = oem_digest(dig)
    src = S.dossier_chiffres(chiff, p, c)
    S.exiger(src / "entete.json",
             f"python {BRIQUES_CHIFFREMENT[chiff][0]} --paquet {p} --chunk {c}")
    chunks = S.lire_chunks(src)
    (racine, preuves), t = S.chrono(lambda: _construire(dig, M, chunks), repeter)
    dossier = S.dossier_digest(dig, chiff, p, c)
    S.ecrire_preuves(dossier / "preuves.bin", preuves)
    S.ecrire_json(dossier / "digest.json", {"algo": NOMS_ALGO[dig], "digest": dig, "chiffrement": chiff,
                                            "racine": racine.hex(), "n_chunks": len(chunks)})
    taille_preuves = sum(len(x) for x in preuves) * M.HASH_LEN
    return {"etape": "oem_digest", "algo": NOMS_ALGO[dig], "chiffrement": chiff, "paquet_MB": p,
            "chunk_KB": c, "n_chunks": len(chunks), "repetitions": len(t),
            "construction_ms_median": S.mediane(t), "debit_MBps": p / (S.mediane(t) / 1e3),
            "racine_octets": M.HASH_LEN, "preuves_octets": taille_preuves,
            "preuves_pct_paquet": 100 * taille_preuves / (p * MB), "dossier": str(dossier)}


# -----------------------------------------------------------------------------
#  ÉTAPE 3 — SIGNATURE DU MANIFESTE
# -----------------------------------------------------------------------------
def cles_oem(sig: str):
    """Clé privée du constructeur : créée une seule fois, puis relue.
    À la création, la clé publique est « installée à l'usine » dans donnees/vehicule/."""
    M = oem_signature(sig)
    f = S.fichier_cle_privee(sig)
    if f.exists():
        sk, pk = M.charger_cle_privee_pem(f.read_bytes())
    else:
        sk, pk = M.generer_cles()
        S.ecrire_octets(f, M.cle_privee_pem(sk))
    S.ecrire_octets(S.fichier_cle_publique(sig), M.cle_publique_octets(pk))
    return M, sk, pk


def signer_manifeste(sig: str, n_entrees: int, version: int = VERSION, chiff=None, dig=None,
                     p=None, c=None, repeter: int = 1) -> dict:
    M, sk, pk = cles_oem(sig)
    entete = digest = None
    if chiff and dig and p and c:              # manifeste d'une vraie campagne
        e, d = S.dossier_chiffres(chiff, p, c) / "entete.json", S.dossier_digest(dig, chiff, p, c) / "digest.json"
        S.exiger(e, f"python {BRIQUES_CHIFFREMENT[chiff][0]} --paquet {p} --chunk {c}")
        S.exiger(d, f"python {BRIQUES_DIGEST[dig][0]} --chiffrement {chiff} --paquet {p} --chunk {c}")
        entete, digest = S.lire_json(e), S.lire_json(d)
    octets = serialiser(construire_manifeste(n_entrees, version, entete=entete, digest=digest))
    signature, t = S.chrono(lambda: M.signer(sk, octets), repeter)
    dossier = S.dossier_manifeste(sig, S.nom_manifeste(n_entrees, chiff, dig, p, c))
    S.ecrire_octets(dossier / "manifeste.json", octets)
    S.ecrire_octets(dossier / "manifeste.sig", signature)
    return {"etape": "oem_signature", "algo": M.NOM_ALGO, "n_entrees": n_entrees, "version": version,
            "repetitions": len(t), "signature_us_median": 1e3 * S.mediane(t),
            "manifeste_octets": len(octets), "signature_octets": len(signature),
            "cle_publique_octets": M.tailles_cle_publique(pk), "dossier": str(dossier)}


# -----------------------------------------------------------------------------
#  Programmes (lignes de commande)
# -----------------------------------------------------------------------------
def _afficher(r: dict):
    for k, v in r.items():
        print(f"  {k:<24}: {v:.3f}" if isinstance(v, float) else f"  {k:<24}: {v}")
    S.resultat(r)


def main_chiffrement(chiff: str):
    ap = argparse.ArgumentParser(description=f"OEM — chiffrement {NOMS_ALGO[chiff]}")
    ap.add_argument("--paquet", type=int, default=4, help="taille du paquet en MB (1, 4, 16, 64)")
    ap.add_argument("--chunk", type=int, default=64, help="taille de chunk en KB (4, 16, 64, 256)")
    ap.add_argument("--repeter", type=int, default=1, help="nombre de chiffrements dans le programme")
    a = ap.parse_args()
    print(f"OEM — chiffrement {NOMS_ALGO[chiff]} : paquet {a.paquet} MB, chunks {a.chunk} KB")
    _afficher(chiffrer(chiff, a.paquet, a.chunk, a.repeter))


def main_digest(dig: str):
    ap = argparse.ArgumentParser(description=f"OEM — {NOMS_ALGO[dig]} sur les chunks chiffrés")
    ap.add_argument("--chiffrement", choices=sorted(BRIQUES_CHIFFREMENT), default="aes128")
    ap.add_argument("--paquet", type=int, default=4)
    ap.add_argument("--chunk", type=int, default=64)
    ap.add_argument("--repeter", type=int, default=1)
    a = ap.parse_args()
    print(f"OEM — {NOMS_ALGO[dig]} sur {a.chiffrement} : paquet {a.paquet} MB, chunks {a.chunk} KB")
    _afficher(calculer_digest(dig, a.chiffrement, a.paquet, a.chunk, a.repeter))


def main_signature(sig: str):
    ap = argparse.ArgumentParser(description=f"OEM — signature du manifeste {NOMS_ALGO[sig]}")
    ap.add_argument("--entrees", type=int, default=50, help="nombre d'entrées du manifeste (10, 50, 100)")
    ap.add_argument("--version", type=int, default=VERSION, help="version de la mise à jour")
    ap.add_argument("--repeter", type=int, default=1)
    ap.add_argument("--chiffrement", choices=sorted(BRIQUES_CHIFFREMENT),
                    help="avec --digest, --paquet, --chunk : manifeste d'une campagne déjà préparée")
    ap.add_argument("--digest", choices=sorted(BRIQUES_DIGEST))
    ap.add_argument("--paquet", type=int)
    ap.add_argument("--chunk", type=int)
    a = ap.parse_args()
    print(f"OEM — signature {NOMS_ALGO[sig]} : manifeste de {a.entrees} entrées")
    _afficher(signer_manifeste(sig, a.entrees, a.version, a.chiffrement, a.digest,
                               a.paquet, a.chunk, a.repeter))
