#!/usr/bin/env python3
# =============================================================================
#  MERKLE TREE — ROOT ONLY (SHA-256) — Update digest d'un paquet OTA   (côté OEM)
# =============================================================================
#
#  Prérequis :  aucun (hashlib fait partie de Python)
#  Lancer   :  python construction_merkle_racine.py --chiffrement aes128 --paquet 4 --chunk 64
#
#  Variante « root only » de OEM/Hash/MerkleTree/ (qui, elle, produit aussi les preuves) :
#     découpage du paquet en chunks -> SHA-256 de chaque chunk -> arbre -> RACINE SEULE.
#     Aucune preuve n'est produite ni diffusée : seule la racine (32 octets) est placée
#     dans le manifeste signé. Le véhicule (TCU/Verification_hash/MerkleTreeRootOnly/)
#     recalcule la racine à partir de TOUS les chunks reçus et la compare.
#
#  La racine est calculée en un seul passage, avec une pile d'au plus ~log2(n)
#  empreintes : l'arbre complet n'est pas gardé en mémoire.
#
#  Même forme d'arbre que OEM/Hash/MerkleTree/construction_merkle.py :
#     - feuille = SHA-256(0x00 || chunk)
#     - noeud   = SHA-256(0x01 || gauche || droite)
#     - étage impair : le dernier élément remonte tel quel
#  -> pour un même paquet, les deux variantes donnent EXACTEMENT la même racine.
# =============================================================================

import hashlib

HASH_LEN = 32          # SHA-256 -> 32 octets
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def leaf_hash(chunk) -> bytes:
    """Empreinte d'une feuille (un chunk)."""
    h = hashlib.sha256(LEAF_PREFIX)
    h.update(chunk)                      # pas de copie du chunk
    return h.digest()


def node_hash(gauche: bytes, droite: bytes) -> bytes:
    """Empreinte d'un noeud interne = hash de ses deux enfants."""
    return hashlib.sha256(NODE_PREFIX + gauche + droite).digest()


def compute_root(chunks) -> bytes:
    """Racine du Merkle tree, calculée en flux (chaque noeud n'est calculé qu'une fois)."""
    pile = []                                            # éléments (hauteur, empreinte)
    for c in chunks:
        hauteur, h = 0, leaf_hash(c)
        while pile and pile[-1][0] == hauteur:           # deux sous-arbres de même taille -> fusion
            h = node_hash(pile.pop()[1], h)
            hauteur += 1
        pile.append((hauteur, h))
    if not pile:
        raise ValueError("paquet vide : aucun chunk")
    h = pile.pop()[1]
    while pile:                                          # fusion des sous-arbres restants (droite -> gauche)
        h = node_hash(pile.pop()[1], h)
    return h


# -----------------------------------------------------------------------------
#  PROGRAMME : étape OEM lancée seule (lit / écrit les fichiers de donnees/, voir stockage.py)
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))      # OEM/etapes_oem.py
    from etapes_oem import main_digest
    main_digest("merkle_racine")
