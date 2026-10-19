#!/usr/bin/env python3
# =============================================================================
#  CONSTRUCTION DU MERKLE TREE (SHA-256) — Update digest d'un paquet OTA   (côté OEM)
# =============================================================================
#
#  Prérequis :  aucun (hashlib fait partie de Python ; il utilise OpenSSL)
#  Lancer   :  python construction_merkle.py      (petite démo)
#
#  Rôle dans le protocole (Phase 1, OEM) :
#     découpage du paquet en chunks -> SHA-256 de chaque chunk -> arbre -> RACINE.
#     La racine (32 octets) est placée dans le manifeste, signé par l'OEM.
#     Chaque chunk est diffusé avec sa PREUVE (les empreintes "voisines").
#     L'arbre est construit sur les chunks CHIFFRÉS produits par OEM/Chiffrement/
#     (Aes128/ ou Aes256/, chiffrement.py) : le véhicule peut ainsi vérifier un chunk
#     AVANT de le déchiffrer.
#
#  Forme de l'arbre :
#     - feuille = SHA-256(0x00 || chunk)            (préfixe 0x00 = "ceci est une feuille")
#     - noeud   = SHA-256(0x01 || gauche || droite) (préfixe 0x01 = "ceci est un noeud")
#       -> on ne peut pas faire passer un noeud pour une feuille (attaque de seconde préimage)
#     - étage impair : le dernier élément remonte tel quel à l'étage du dessus
#       (même forme d'arbre que la RFC 6962, Certificate Transparency)
#
#  La vérification (côté véhicule) est dans verification_merkle.py.
#  leaf_hash et node_hash doivent être IDENTIQUES dans les deux fichiers.
# =============================================================================

import hashlib

HASH_LEN = 32          # SHA-256 -> 32 octets
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


# -----------------------------------------------------------------------------
#  1. Empreintes
# -----------------------------------------------------------------------------
def sha256(data) -> bytes:
    """SHA-256 -> 32 octets bruts (hashlib accepte bytes et memoryview)."""
    return hashlib.sha256(data).digest()


def leaf_hash(chunk) -> bytes:
    """Empreinte d'une feuille (un chunk)."""
    h = hashlib.sha256(LEAF_PREFIX)
    h.update(chunk)                      # pas de copie du chunk
    return h.digest()


def node_hash(gauche: bytes, droite: bytes) -> bytes:
    """Empreinte d'un noeud interne = hash de ses deux enfants."""
    return hashlib.sha256(NODE_PREFIX + gauche + droite).digest()


# -----------------------------------------------------------------------------
#  2. Découpage du paquet en chunks
# -----------------------------------------------------------------------------
def split_chunks(package: bytes, chunk_size: int) -> list:
    """Découpe le paquet en chunks de chunk_size octets (le dernier peut être plus court).
    memoryview : découpage SANS copie mémoire."""
    mv = memoryview(package)
    n = max(1, -(-len(package) // chunk_size))          # division arrondie au-dessus
    return [mv[i * chunk_size:(i + 1) * chunk_size] for i in range(n)]


# -----------------------------------------------------------------------------
#  3. Construction de l'arbre complet (nécessaire à l'OEM pour produire les preuves)
# -----------------------------------------------------------------------------
def build_tree(chunks) -> list:
    """Renvoie la liste des étages : levels[0] = feuilles, levels[-1] = [racine]."""
    level = [leaf_hash(c) for c in chunks]               # étage 0 : une feuille par chunk
    levels = [level]
    while len(level) > 1:
        suivant = [node_hash(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:                               # nombre impair : le dernier remonte
            suivant.append(level[-1])
        level = suivant
        levels.append(level)
    return levels


def root_of(levels) -> bytes:
    """La racine = l'unique élément du dernier étage."""
    return levels[-1][0]


# -----------------------------------------------------------------------------
#  4. Calcul de la racine SEULE (sans garder l'arbre) — mémoire très faible
# -----------------------------------------------------------------------------
def compute_root(chunks) -> bytes:
    """Calcule la racine en flux, avec une pile d'au plus ~log2(n) empreintes.
    Donne exactement la même racine que build_tree."""
    pile = []                                            # éléments (hauteur, empreinte)
    for c in chunks:
        hauteur, h = 0, leaf_hash(c)
        while pile and pile[-1][0] == hauteur:           # deux sous-arbres de même taille -> fusion
            h = node_hash(pile.pop()[1], h)
            hauteur += 1
        pile.append((hauteur, h))
    h = pile.pop()[1]
    while pile:                                          # fusion des sous-arbres restants (droite -> gauche)
        h = node_hash(pile.pop()[1], h)
    return h


# -----------------------------------------------------------------------------
#  5. Preuve d'un chunk (chemin des voisins jusqu'à la racine)
# -----------------------------------------------------------------------------
def proof(levels, index: int) -> list:
    """Liste des empreintes voisines du chunk `index`, de la feuille vers la racine.
    Aux étages où le noeud n'a pas de voisin (dernier d'un étage impair), rien n'est ajouté."""
    chemin = []
    for level in levels[:-1]:
        voisin = index ^ 1                               # voisin = index pair <-> impair
        if voisin < len(level):
            chemin.append(level[voisin])
        index //= 2
    return chemin


def all_proofs(levels) -> list:
    """Preuves de tous les chunks (ce que l'OEM diffuse avec chaque chunk)."""
    return [proof(levels, i) for i in range(len(levels[0]))]


def tree_depth(n_chunks: int) -> int:
    """Nombre d'étages au-dessus des feuilles (= taille max d'une preuve)."""
    return (n_chunks - 1).bit_length() if n_chunks > 1 else 0


# -----------------------------------------------------------------------------
#  DÉMO
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import os
    paquet = os.urandom(1024 * 1024)                     # 1 MB (des octets aléatoires, comme un paquet chiffré)
    chunks = split_chunks(paquet, 64 * 1024)
    levels = build_tree(chunks)
    racine = root_of(levels)
    p = proof(levels, 5)
    print(f"Paquet            : {len(paquet)} octets en {len(chunks)} chunks de 64 KB")
    print(f"Arbre             : {len(levels)} étages ({sum(map(len, levels))} empreintes)")
    print(f"Racine (manifeste): {racine.hex()}")
    print(f"Racine en flux    : {'identique' if compute_root(chunks) == racine else 'DIFFÉRENTE !'}")
    print(f"Preuve du chunk 5 : {len(p)} empreintes = {len(p) * HASH_LEN} octets")
