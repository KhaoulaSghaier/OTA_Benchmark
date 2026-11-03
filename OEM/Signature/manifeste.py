#!/usr/bin/env python3
# =============================================================================
#  MANIFESTE OTA — format commun aux briques de signature (côté OEM)
#  (ECDSA P-256, Ed25519, et plus tard RSA-3072)
# =============================================================================
#
#  Le manifeste est la « carte d'identité » de la mise à jour. Il est LISIBLE
#  (il n'est pas chiffré) : on le SIGNE pour prouver qu'il vient du constructeur
#  et qu'il n'a pas été modifié.
#
#  Contenu :
#     - campagne et version (le véhicule refuse une version <= à la sienne : anti-rejeu) ;
#     - "chiffrement" : l'en-tête public du chiffrement (algorithme, préfixe de nonce,
#       taille et nombre de chunks, taille totale), produit par OEM/Chiffrement/ ;
#     - "digest" : la racine / le digest (32 octets) produit par OEM/Hash/ ;
#     - N entrées (10, 50 ou 100 dans le document de la prof) : une par composant /
#       calculateur (ECU) mis à jour, avec sa version, sa taille et une empreinte.
#  Le même format est utilisé par tous les algorithmes de signature, pour que leurs
#  mesures soient comparables.
#
#  Sérialisation CANONIQUE : JSON avec clés triées, sans espaces, en UTF-8.
#  Le même manifeste donne toujours exactement les mêmes octets : la signature
#  porte sur ces octets.
#
#  Côté véhicule, le manifeste est relu (json) seulement APRÈS vérification de la
#  signature : voir TCU/Verification_signature/<Algo>/verification_signature.py.
# =============================================================================

import hashlib
import json

HASH_LEN = 32
FORMAT = "OTA-manifeste/1"


def _empreinte(texte: str) -> str:
    """Empreinte SHA-256 (hex) reproductible, pour remplir les champs de démonstration."""
    return hashlib.sha256(texte.encode()).hexdigest()


def construire_manifeste(n_entrees: int, version: int = 1, campagne: str = "OTA-CAMPAIGN-001",
                         entete: dict = None, digest: dict = None) -> dict:
    """Construit un manifeste de n_entrees entrées.

    entete : en-tête public du chiffrement (donnees/oem/chiffres/.../entete.json).
    digest : {"algo": ..., "racine": hex} (donnees/oem/digest/.../digest.json).
    Sans eux (benchmark de la signature seule), des valeurs de démonstration
    reproductibles sont utilisées : mêmes paramètres -> mêmes octets."""
    if n_entrees < 1:
        raise ValueError("un manifeste contient au moins une entrée")
    if entete is None:
        entete = {"algo": "AES-128-GCM", "nonce_prefix": _empreinte(f"nonce-{campagne}")[:8],
                  "chunk_size": 65536, "n_chunks": 1024, "total_len": 64 * 1024 * 1024}
    if digest is None:
        digest = {"algo": "Merkle tree SHA-256", "racine": _empreinte(f"racine-{campagne}-{version}")}
    if len(bytes.fromhex(digest["racine"])) != HASH_LEN:
        raise ValueError(f"la racine / le digest doit faire {HASH_LEN} octets")
    entrees = [{
        "ecu": f"ECU-{i + 1:03d}",
        "composant": f"module_{i + 1:03d}",
        "version": f"{1 + i % 5}.{i % 10}.{version}",
        "taille_octets": 65536 * (1 + i % 32),
        "sha256": _empreinte(f"{campagne}/v{version}/ECU-{i + 1:03d}"),
    } for i in range(n_entrees)]
    return {
        "format": FORMAT,
        "campagne": campagne,
        "version": version,
        "chiffrement": {k: entete[k] for k in ("algo", "nonce_prefix", "chunk_size",
                                               "n_chunks", "total_len")},
        "digest": {"algo": digest["algo"], "racine": digest["racine"]},
        "nombre_entrees": n_entrees,
        "entrees": entrees,
    }


def serialiser(manifeste: dict) -> bytes:
    """Octets canoniques du manifeste : ce sont EUX qui sont signés."""
    return json.dumps(manifeste, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


if __name__ == "__main__":
    for n in (10, 50, 100):
        m = serialiser(construire_manifeste(n))
        print(f"{n:>3} entrées -> {len(m):>6} octets   SHA-256 = {hashlib.sha256(m).hexdigest()[:32]}...")
