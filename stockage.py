#!/usr/bin/env python3
# =============================================================================
#  STOCKAGE — les fichiers échangés entre l'OEM et le véhicule (TCU)
# =============================================================================
#
#  Chaque étape du protocole est un programme séparé (côté OEM ou côté TCU).
#  Elles ne se parlent PAS en mémoire : elles se passent des FICHIERS, comme dans
#  une vraie campagne OTA. Ce module dit où sont ces fichiers et comment les lire
#  ou les écrire. C'est la seule « dépendance » partagée entre OEM/ et TCU/.
#
#  Arborescence (dossier donnees/ à la racine, ignoré par Git) :
#
#    donnees/
#      oem/                                  <- produit par le constructeur
#        firmware/<P>MB.bin (+ .sha256)          firmware en clair (simulé)
#        chiffres/<chiffrement>/<P>MB_<C>KB/     DOSSIER DES CHIFFRÉS (diffusé)
#            entete.json                         en-tête public du chiffrement
#            chunks/chunk_000000.bin ...         un fichier par chunk chiffré
#        digest/<digest>/<chiffrement>/<P>MB_<C>KB/
#            digest.json                         racine / digest (32 octets)
#            preuves.bin                         preuve, maillon ou empreinte par chunk
#        manifestes/<signature>/<nom>/
#            manifeste.json + manifeste.sig      manifeste signé (diffusé)
#        cles/<signature>_privee.pem             clé privée : RESTE chez l'OEM
#      canal_cle/<chiffrement>/<P>MB_<C>KB.cek   CEK transmise aux véhicules ciblés
#                                                (simule la brique CP-ABE)
#      vehicule/cles/<signature>_publique.bin    clé publique installée à l'usine
#      tcu/firmware/<chiffrement>/<P>MB_<C>KB.bin firmware déchiffré par le véhicule
#
#  Le dossier peut être changé avec la variable d'environnement OTA_DONNEES.
# =============================================================================

import json
import os
import struct
import sys
import time
from pathlib import Path
from types import SimpleNamespace

RACINE_PROJET = Path(__file__).resolve().parent
DONNEES = Path(os.environ.get("OTA_DONNEES", RACINE_PROJET / "donnees"))


# -----------------------------------------------------------------------------
#  Chemins
# -----------------------------------------------------------------------------
def combo(paquet_mb: int, chunk_kb: int) -> str:
    return f"{paquet_mb}MB_{chunk_kb}KB"


def dossier_firmware() -> Path:
    return DONNEES / "oem" / "firmware"


def dossier_chiffres(chiff: str, p: int, c: int) -> Path:
    return DONNEES / "oem" / "chiffres" / chiff / combo(p, c)


def fichier_cek(chiff: str, p: int, c: int) -> Path:
    return DONNEES / "canal_cle" / chiff / f"{combo(p, c)}.cek"


def dossier_digest(dig: str, chiff: str, p: int, c: int) -> Path:
    return DONNEES / "oem" / "digest" / dig / chiff / combo(p, c)


def fichier_cle_privee(sig: str) -> Path:
    return DONNEES / "oem" / "cles" / f"{sig}_privee.pem"


def fichier_cle_publique(sig: str) -> Path:
    return DONNEES / "vehicule" / "cles" / f"{sig}_publique.bin"


def dossier_manifeste(sig: str, nom: str) -> Path:
    return DONNEES / "oem" / "manifestes" / sig / nom


def fichier_dechiffre(chiff: str, p: int, c: int) -> Path:
    return DONNEES / "tcu" / "firmware" / chiff / f"{combo(p, c)}.bin"


def nom_manifeste(n_entrees: int, chiff=None, dig=None, p=None, c=None) -> str:
    """Nom du dossier d'un manifeste : seul (benchmark de signature) ou lié à une campagne."""
    if chiff and dig and p and c:
        return f"{chiff}_{dig}_{combo(p, c)}_{n_entrees}entrees"
    return f"{n_entrees}entrees"


def exiger(chemin: Path, commande: str):
    """Arrête le programme proprement si un fichier produit par une étape précédente manque."""
    if not chemin.exists():
        sys.exit(f"ERREUR : {chemin} introuvable.\n"
                 f"  Cette étape dépend d'une étape précédente. Lancer d'abord :\n  {commande}")


# -----------------------------------------------------------------------------
#  Lecture / écriture
# -----------------------------------------------------------------------------
def ecrire_octets(chemin: Path, data: bytes):
    chemin.parent.mkdir(parents=True, exist_ok=True)
    chemin.write_bytes(data)


def ecrire_json(chemin: Path, obj):
    chemin.parent.mkdir(parents=True, exist_ok=True)
    chemin.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")


def lire_json(chemin: Path):
    return json.loads(chemin.read_text(encoding="utf-8"))


def ecrire_chunks(dossier: Path, chunks: list):
    """Écrit un fichier par chunk chiffré (chunks/chunk_000000.bin, ...).
    Les fichiers d'une exécution précédente plus longue sont supprimés."""
    d = dossier / "chunks"
    d.mkdir(parents=True, exist_ok=True)
    for i, c in enumerate(chunks):
        (d / f"chunk_{i:06d}.bin").write_bytes(c)
    for f in d.glob("chunk_*.bin"):
        if int(f.stem.split("_")[1]) >= len(chunks):
            f.unlink()


def lire_chunks(dossier: Path) -> list:
    """Relit les chunks chiffrés dans l'ordre de leur numéro."""
    return [f.read_bytes() for f in sorted((dossier / "chunks").glob("chunk_*.bin"))]


def ecrire_preuves(chemin: Path, preuves: list):
    """preuves = une liste (par chunk) de valeurs de 32 octets.
    Format : pour chaque chunk, 1 octet = nombre k de valeurs, puis k x 32 octets."""
    morceaux = []
    for p in preuves:
        morceaux.append(struct.pack("B", len(p)))
        morceaux.extend(p)
    ecrire_octets(chemin, b"".join(morceaux))


def lire_preuves(chemin: Path) -> list:
    data, pos, out = chemin.read_bytes(), 0, []
    while pos < len(data):
        k = data[pos]; pos += 1
        out.append([data[pos + 32 * j: pos + 32 * (j + 1)] for j in range(k)])
        pos += 32 * k
    return out


def entete_vers_dict(h, algo: str) -> dict:
    return {"algo": algo, "campaign_id": h.campaign_id.hex(), "version": h.version,
            "nonce_prefix": h.nonce_prefix.hex(), "chunk_size": h.chunk_size,
            "n_chunks": h.n_chunks, "total_len": h.total_len}


def dict_vers_entete(d: dict):
    """En-tête utilisable par les fonctions de déchiffrement (mêmes attributs que Header)."""
    return SimpleNamespace(campaign_id=bytes.fromhex(d["campaign_id"]), version=d["version"],
                           nonce_prefix=bytes.fromhex(d["nonce_prefix"]),
                           chunk_size=d["chunk_size"], n_chunks=d["n_chunks"],
                           total_len=d["total_len"])


# -----------------------------------------------------------------------------
#  Mesure et affichage
# -----------------------------------------------------------------------------
def chrono(f, repeter: int = 1):
    """Exécute f() `repeter` fois -> (dernier résultat, liste des durées en ms)."""
    durees, r = [], None
    for _ in range(max(1, repeter)):
        t0 = time.perf_counter()
        r = f()
        durees.append((time.perf_counter() - t0) * 1e3)
    return r, durees


def mediane(v: list) -> float:
    s = sorted(v); n = len(s)
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2


def resultat(d: dict):
    """Dernière ligne de chaque programme : un JSON lisible par une machine.
    Le moniteur de ressources la garde dans stdout.log de chaque répétition."""
    print("RESULTAT " + json.dumps(d, ensure_ascii=False), flush=True)
