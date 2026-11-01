#!/usr/bin/env python3
# =============================================================================
#  MANIFESTE OTA — format commun aux 3 briques de signature
#  (ECDSA P-256, Ed25519, RSA-3072)
# =============================================================================
#
#  Le manifeste est la « carte d'identité » de la mise à jour. Il est LISIBLE
#  (il n'est pas chiffré) : on le SIGNE pour prouver qu'il vient du constructeur
#  et qu'il n'a pas été modifié.
#
#  Contenu :
#     - un en-tête fixe : campagne, version, algorithmes, découpage du paquet,
#       racine Merkle (32 octets) calculée par la brique Update digest ;
#     - N entrées (10, 50 ou 100 dans le document de la prof) : une par
#       composant / calculateur (ECU) mis à jour, avec sa version, sa taille et
#       l'empreinte SHA-256 de son image.
#
#  Sérialisation CANONIQUE : JSON avec clés triées, sans espaces, en UTF-8.
#  Le même manifeste donne donc toujours exactement les mêmes octets, ce qui est
#  indispensable : la signature porte sur ces octets.
#
#  Ce fichier est utilisé par OEM/Signature/<Algo>/ (construction + signature)
#  et par TCU/Verification_signature/<Algo>/ (lecture après vérification).
# =============================================================================

import hashlib
import json

HASH_LEN = 32


def _empreinte(texte: str) -> str:
    """Empreinte SHA-256 (hex) reproductible, pour remplir les champs de démonstration."""
    return hashlib.sha256(texte.encode()).hexdigest()


def construire_manifeste(n_entrees: int, version: int = 1, campagne: str = "OTA-CAMPAIGN-001",
                         racine_merkle: bytes = None, chunk_size: int = 64 * 1024,
                         n_chunks: int = 1024) -> dict:
    """Construit un manifeste de démonstration avec n_entrees entrées.
    Le contenu est reproductible (mêmes paramètres -> mêmes octets), sauf la racine
    si on en fournit une autre."""
    if n_entrees < 1:
        raise ValueError("un manifeste contient au moins une entrée")
    racine = racine_merkle if racine_merkle is not None else bytes.fromhex(_empreinte(f"racine-{campagne}-{version}"))
    if len(racine) != HASH_LEN:
        raise ValueError(f"la racine Merkle doit faire {HASH_LEN} octets")
    entrees = []
    for i in range(n_entrees):
        entrees.append({
            "ecu": f"ECU-{i + 1:03d}",
            "composant": f"module_{i + 1:03d}",
            "version": f"{1 + i % 5}.{i % 10}.{version}",
            "taille_octets": 65536 * (1 + i % 32),
            "sha256": _empreinte(f"{campagne}/v{version}/ECU-{i + 1:03d}"),
        })
    return {
        "format": "OTA-manifeste/1",
        "campagne": campagne,
        "version": version,
        "chiffrement": "AES-128-GCM",
        "digest": "Merkle tree SHA-256",
        "taille_chunk": chunk_size,
        "nombre_chunks": n_chunks,
        "racine_merkle": racine.hex(),
        "nombre_entrees": n_entrees,
        "entrees": entrees,
    }


def serialiser(manifeste: dict) -> bytes:
    """Octets canoniques du manifeste : ce sont EUX qui sont signés."""
    return json.dumps(manifeste, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def lire(octets: bytes) -> dict:
    """Relit un manifeste (côté TCU, seulement APRÈS vérification de la signature)."""
    return json.loads(octets.decode("utf-8"))


if __name__ == "__main__":
    for n in (10, 50, 100):
        m = serialiser(construire_manifeste(n))
        print(f"{n:>3} entrées -> {len(m):>6} octets   SHA-256 = {hashlib.sha256(m).hexdigest()[:32]}...")
