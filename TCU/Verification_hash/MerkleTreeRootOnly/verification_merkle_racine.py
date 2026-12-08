#!/usr/bin/env python3
# =============================================================================
#  VÉRIFICATION MERKLE — ROOT ONLY (SHA-256) — intégrité du paquet reçu   (côté TCU)
# =============================================================================
#
#  Prérequis :  aucun (hashlib fait partie de Python)
#  Lancer   :  python verification_merkle_racine.py --chiffrement aes128 --paquet 4 --chunk 64
#
#  Variante « root only » de TCU/Verification_hash/MerkleTree/ (separate proofs) :
#     le TCU connaît la racine (manifeste signé par l'OEM) et le nombre de chunks.
#     Il recalcule la racine à partir de TOUS les chunks reçus (n feuilles + n-1 noeuds,
#     chaque noeud calculé une seule fois) et la compare à la racine signée.
#     Aucune preuve n'est nécessaire.
#
#  Différences avec la variante « separate proofs » :
#     + plus rapide : pas de recalcul du chemin jusqu'à la racine pour chaque chunk ;
#     + rien d'autre que la racine (32 octets) à recevoir ;
#     - il faut avoir reçu TOUT le paquet avant de vérifier ;
#     - en cas d'échec, le paquet est rejeté sans savoir QUEL chunk est faux
#       (impossible de redemander un seul chunk).
#
#  La POSITION des chunks est imposée par leur ordre : un chunk déplacé change la racine.
#  La construction est dans OEM/Hash/MerkleTreeRootOnly/construction_merkle_racine.py.
#  leaf_hash, node_hash et la forme de l'arbre doivent être IDENTIQUES dans les deux fichiers.
# =============================================================================

import hashlib
import hmac

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


class IntegrityError(Exception):
    """Un chunk a été modifié, déplacé, remplacé, ajouté ou supprimé."""


# -----------------------------------------------------------------------------
#  FORMAT COMMUN (identique à construction_merkle_racine.py)
# -----------------------------------------------------------------------------
def leaf_hash(chunk) -> bytes:
    h = hashlib.sha256(LEAF_PREFIX)
    h.update(chunk)
    return h.digest()


def node_hash(gauche: bytes, droite: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + gauche + droite).digest()


def compute_root(chunks) -> bytes:
    """Recalcule la racine en un seul passage, avec une pile d'au plus ~log2(n) empreintes."""
    pile = []                                            # éléments (hauteur, empreinte)
    for c in chunks:
        hauteur, h = 0, leaf_hash(c)
        while pile and pile[-1][0] == hauteur:           # deux sous-arbres de même taille -> fusion
            h = node_hash(pile.pop()[1], h)
            hauteur += 1
        pile.append((hauteur, h))
    if not pile:
        raise IntegrityError("aucun chunk reçu")
    h = pile.pop()[1]
    while pile:                                          # fusion des sous-arbres restants (droite -> gauche)
        h = node_hash(pile.pop()[1], h)
    return h


# -----------------------------------------------------------------------------
#  VÉRIFICATION (même signature que les autres briques de digest)
# -----------------------------------------------------------------------------
def verify_package(chunks: list, preuves: list, racine: bytes, n_chunks: int) -> None:
    """Vérifie tout le paquet : racine recalculée == racine signée.
    `preuves` est ignoré (aucune preuve en root only). Lève IntegrityError si invalide."""
    if len(chunks) != n_chunks:
        raise IntegrityError(f"{len(chunks)} chunks reçus au lieu de {n_chunks} (ajout/suppression ?)")
    if not hmac.compare_digest(compute_root(chunks), racine):   # comparaison en temps constant
        raise IntegrityError("paquet rejeté : la racine recalculée ne correspond pas à la racine signée")


# -----------------------------------------------------------------------------
#  PROGRAMME : étape TCU lancée seule (lit / écrit les fichiers de donnees/, voir stockage.py)
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))      # TCU/etapes_tcu.py
    from etapes_tcu import main_verification_digest
    main_verification_digest("merkle_racine")
