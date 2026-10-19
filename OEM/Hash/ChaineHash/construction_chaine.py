#!/usr/bin/env python3
# =============================================================================
#  CONSTRUCTION DE LA CHAÎNE DE HACHAGE (SHA-256) — Update digest d'un paquet OTA
#  (côté OEM)
# =============================================================================
#
#  Prérequis :  aucun (hashlib fait partie de Python ; il utilise OpenSSL)
#  Lancer   :  python construction_chaine.py      (petite démo)
#
#  Rôle dans le protocole (Phase 1, OEM) :
#     découpage du paquet en chunks -> chaînage À REBOURS -> DIGEST (32 octets).
#     Le digest est placé dans le manifeste, signé par l'OEM.
#     Chaque chunk est diffusé avec UN maillon de 32 octets : l'empreinte attendue
#     du chunk SUIVANT.
#
#  La chaîne est construite sur les chunks CHIFFRÉS produits par OEM/Chiffrement/
#  (Aes128/, Aes256/ ou Chacha20Poly1305/, chiffrement.py) : le véhicule vérifie chaque chunk AVANT
#  de le déchiffrer, sans avoir besoin de la clé.
#
#  Principe (chaînage à rebours, schéma de Gennaro–Rohatgi) :
#     L_n = FIN                                 (constante documentée : « fin de chaîne »)
#     L_i = SHA-256(0x02 || chunk_i || L_{i+1})  pour i = n-1, ..., 0  (de la fin vers le début)
#     digest = L_0                              (ce qui va dans le manifeste signé)
#     diffusion : chunk_0 + L_1, chunk_1 + L_2, ..., chunk_{n-1} + L_n
#
#  Côté véhicule : il connaît L_0 (manifeste signé). Il reçoit chunk_0 + L_1 et
#  vérifie SHA-256(0x02 || chunk_0 || L_1) == L_0. Si c'est bon, chunk_0 est
#  authentique ET L_1 aussi : il sert à vérifier le chunk suivant, etc.
#  -> chaque chunk est vérifié DÈS SON ARRIVÉE, dans l'ordre, en mémoire constante.
#
#  Chaîne vs Merkle tree (l'autre brique de digest du projet) :
#     + 32 octets diffusés par chunk (au lieu de log2(n) x 32 pour une preuve Merkle) ;
#     + 1 seul SHA-256 par chunk à la vérification (Merkle : 1 + log2(n)) ;
#     + mémoire constante côté véhicule ;
#     - les chunks doivent être vérifiés DANS L'ORDRE : un chunk perdu bloque la
#       vérification des suivants (le Merkle tree, lui, vérifie un chunk isolé) ;
#     - l'OEM doit connaître tout le paquet avant de commencer (calcul à rebours).
#
#  La vérification (côté véhicule) est dans verification_chaine.py.
#  HASH_LEN, PREFIXE et FIN doivent être IDENTIQUES dans les deux fichiers.
# =============================================================================

import hashlib

HASH_LEN = 32          # SHA-256 -> 32 octets
ALGO = "sha256"
PREFIXE = b"\x02"      # séparation de domaine (le Merkle tree utilise 0x00 et 0x01)

# Fin de chaîne : constante fixe et documentée. C'est le maillon diffusé avec le
# DERNIER chunk ; une chaîne vide a donc ce digest.
FIN = hashlib.sha256(b"Projet_OTA:chaine-hachage:fin").digest()
GRAINE = FIN           # ancien nom, gardé pour compatibilité avec automatisation.py


# -----------------------------------------------------------------------------
#  1. Empreinte d'un maillon
# -----------------------------------------------------------------------------
def sha256(data) -> bytes:
    """SHA-256 -> 32 octets bruts (hashlib accepte bytes et memoryview)."""
    return hashlib.sha256(data).digest()


def link_hash(chunk, suivant: bytes) -> bytes:
    """L_i = SHA-256(0x02 || chunk_i || L_{i+1}). Pas de copie du chunk."""
    h = hashlib.sha256(PREFIXE)
    h.update(chunk)
    h.update(suivant)
    return h.digest()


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
#  3. Construction de la chaîne complète (l'OEM en a besoin : il diffuse les maillons)
# -----------------------------------------------------------------------------
def build_chaine(chunks) -> list:
    """Renvoie [L_0, L_1, ..., L_{n-1}], calculés de la fin vers le début.
    L_0 est le digest ; L_{i+1} est le maillon diffusé avec le chunk i."""
    n = len(chunks)
    chaine = [b""] * n
    suivant = FIN
    for i in range(n - 1, -1, -1):
        suivant = link_hash(chunks[i], suivant)
        chaine[i] = suivant
    return chaine


def root_of(chaine) -> bytes:
    """Le digest signé = L_0 (même nom que pour le Merkle tree). Chaîne vide -> FIN."""
    return chaine[0] if chaine else FIN


def maillons_diffuses(chaine) -> list:
    """Maillon envoyé avec chaque chunk : chunk i part avec L_{i+1} (le dernier avec FIN)."""
    return list(chaine[1:]) + [FIN] if chaine else []


# -----------------------------------------------------------------------------
#  4. Calcul du digest SEUL (sans garder les maillons) — mémoire constante
# -----------------------------------------------------------------------------
def compute_digest_stream(chunks) -> bytes:
    """Digest L_0 en ne gardant qu'un seul maillon à la fois (parcours à rebours).
    Donne exactement le même digest que root_of(build_chaine(chunks))."""
    suivant = FIN
    for i in range(len(chunks) - 1, -1, -1):
        suivant = link_hash(chunks[i], suivant)
    return suivant


# -----------------------------------------------------------------------------
#  5. Ce que l'OEM publie : digest (manifeste signé) + un maillon par chunk
# -----------------------------------------------------------------------------
def manifeste(chunks) -> dict:
    """Digest pour le manifeste signé (32 octets), et maillons diffusés avec les chunks
    (32 octets par chunk, l'équivalent des preuves du Merkle tree)."""
    chaine = build_chaine(chunks)
    return {
        "hachage": "SHA-256",
        "n_chunks": len(chunks),
        "digest": root_of(chaine),
        "maillons": maillons_diffuses(chaine),
        "taille_digest_octets": HASH_LEN,
        "taille_maillons_octets": len(chaine) * HASH_LEN,
    }


def chain_length(n_chunks: int) -> int:
    """Nombre de maillons = nombre de chunks (la longueur de la chaîne)."""
    return max(0, n_chunks)


# -----------------------------------------------------------------------------
#  DÉMO
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import os
    paquet = os.urandom(1024 * 1024)                     # 1 MB (des octets aléatoires, comme un paquet chiffré)
    chunks = split_chunks(paquet, 64 * 1024)
    chaine = build_chaine(chunks)
    digest = root_of(chaine)
    print(f"Paquet            : {len(paquet)} octets en {len(chunks)} chunks de 64 KB")
    print(f"Chaîne            : {len(chaine)} maillons de {HASH_LEN} octets (calculés à rebours)")
    print(f"Digest (manifeste): {digest.hex()}")
    print(f"Digest en flux    : {'identique' if compute_digest_stream(chunks) == digest else 'DIFFÉRENT !'}")
    print(f"Fin de chaîne     : {FIN.hex()}")
    print(f"Diffusé en plus   : {len(chaine) * HASH_LEN} octets (1 maillon de 32 o par chunk)")
