#!/usr/bin/env python3
# =============================================================================
#  CONSTRUCTION DE LA LISTE PLATE DE HACHAGES (SHA-256) — Update digest d'un
#  paquet OTA   (côté OEM)
# =============================================================================
#
#  Prérequis :  aucun (hashlib fait partie de Python ; il utilise OpenSSL)
#  Lancer   :  python construction_flat.py      (petite démo)
#
#  Rôle dans le protocole (Phase 1, OEM) :
#     découpage du paquet en chunks -> SHA-256 de chaque chunk -> liste des n
#     empreintes -> DIGEST (32 octets) = hachage de la liste.
#     Le digest est placé dans le manifeste, signé par l'OEM.
#     Chaque chunk est diffusé avec SON empreinte de 32 octets (la liste complète
#     voyage donc avec le paquet) ; la liste n'a pas besoin d'être signée elle-même :
#     le digest signé l'authentifie.
#
#  La liste est construite sur les chunks CHIFFRÉS produits par OEM/Chiffrement/
#  (Aes128/, Aes256/ ou Chacha20Poly1305/, chiffrement.py) : le véhicule vérifie
#  chaque chunk AVANT de le déchiffrer, sans avoir besoin de la clé.
#
#  Forme de la liste :
#     e_i    = SHA-256(0x03 || chunk_i)                  (empreinte du chunk i, 32 octets)
#     liste  = [e_0, e_1, ..., e_{n-1}]                  (dans l'ORDRE des chunks)
#     digest = SHA-256(0x04 || e_0 || e_1 || ... || e_{n-1})   (ce qui va dans le manifeste signé)
#     diffusion : chunk_0 + e_0, chunk_1 + e_1, ..., chunk_{n-1} + e_{n-1}
#
#  Séparation de domaine : 0x03 (empreinte d'un chunk) et 0x04 (digest de la liste)
#  s'ajoutent à 0x00/0x01 (Merkle tree) et 0x02 (chaîne), de sorte qu'une valeur
#  produite par une brique ne peut jamais passer pour une valeur d'une autre.
#
#  Côté véhicule : il connaît le digest (manifeste signé). Il reçoit les n empreintes
#  avec les chunks, vérifie UNE FOIS que SHA-256(0x04 || liste) == digest, puis chaque
#  chunk avec UN seul SHA-256 : SHA-256(0x03 || chunk_i) == e_i.
#
#  Liste plate vs Merkle tree vs chaîne (les autres briques de digest du projet) :
#     + chaque chunk se vérifie SEUL, dans n'importe quel ordre, avec 1 seul SHA-256
#       (Merkle : 1 + log2(n) ; chaîne : dans l'ordre uniquement) ;
#     + la construction est la plus simple et se calcule en un seul passage, sans
#       connaître le paquet entier d'avance (la chaîne se calcule à rebours) ;
#     + 32 octets diffusés par chunk, comme la chaîne (Merkle : log2(n) x 32) ;
#     - la liste des n empreintes doit être reçue ET authentifiée AVANT de vérifier
#       le premier chunk : le véhicule garde n x 32 octets en mémoire (la chaîne
#       et son vérificateur en flux n'en gardent que 32).
#
#  La vérification (côté véhicule) est dans verification_flat.py.
#  HASH_LEN, PREFIXE_CHUNK et PREFIXE_LISTE doivent être IDENTIQUES dans les deux fichiers.
# =============================================================================

import hashlib

HASH_LEN = 32          # SHA-256 -> 32 octets
ALGO = "sha256"
PREFIXE_CHUNK = b"\x03"    # séparation de domaine : empreinte d'un chunk
PREFIXE_LISTE = b"\x04"    # séparation de domaine : digest de la liste


# -----------------------------------------------------------------------------
#  1. Empreintes
# -----------------------------------------------------------------------------
def sha256(data) -> bytes:
    """SHA-256 -> 32 octets bruts (hashlib accepte bytes et memoryview)."""
    return hashlib.sha256(data).digest()


def chunk_hash(chunk) -> bytes:
    """e_i = SHA-256(0x03 || chunk_i). Pas de copie du chunk."""
    h = hashlib.sha256(PREFIXE_CHUNK)
    h.update(chunk)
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
#  3. Construction de la liste complète (l'OEM en a besoin : il diffuse les empreintes)
# -----------------------------------------------------------------------------
def build_liste(chunks) -> list:
    """Renvoie [e_0, ..., e_{n-1}] : liste[i] = SHA-256(0x03 || chunks[i])."""
    return [chunk_hash(c) for c in chunks]


def digest_of(empreintes) -> bytes:
    """Digest de la liste = SHA-256(0x04 || e_0 || ... || e_{n-1}).
    L'ordre compte : permuter deux empreintes change le digest."""
    return hashlib.sha256(PREFIXE_LISTE + b"".join(empreintes)).digest()


def root_of(liste) -> bytes:
    """Le digest signé (même nom que pour le Merkle tree et la chaîne). Liste vide -> digest de rien."""
    return digest_of(liste)


def empreintes_diffusees(liste) -> list:
    """Empreinte envoyée avec chaque chunk : le chunk i part avec e_i."""
    return list(liste)


# -----------------------------------------------------------------------------
#  4. Calcul du digest SEUL (sans garder la liste) — mémoire constante
# -----------------------------------------------------------------------------
def compute_digest_stream(chunks) -> bytes:
    """Calcule le digest en flux, en ne gardant qu'une seule empreinte à la fois.
    Donne exactement le même digest que root_of(build_liste(chunks))."""
    h = hashlib.sha256(PREFIXE_LISTE)
    for c in chunks:
        h.update(chunk_hash(c))
    return h.digest()


# -----------------------------------------------------------------------------
#  5. Ce que l'OEM publie : digest (manifeste signé) + une empreinte par chunk
# -----------------------------------------------------------------------------
def manifeste(chunks) -> dict:
    """Digest pour le manifeste signé (32 octets), et empreintes diffusées avec les chunks
    (32 octets par chunk, comme les maillons de la chaîne)."""
    liste = build_liste(chunks)
    return {
        "hachage": "SHA-256",
        "n_chunks": len(chunks),
        "digest": root_of(liste),
        "empreintes": empreintes_diffusees(liste),
        "taille_digest_octets": HASH_LEN,
        "taille_empreintes_octets": len(liste) * HASH_LEN,
    }


def list_length(n_chunks: int) -> int:
    """Nombre d'empreintes de la liste = nombre de chunks."""
    return max(0, n_chunks)


# -----------------------------------------------------------------------------
#  DÉMO
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import os
    paquet = os.urandom(1024 * 1024)                     # 1 MB (des octets aléatoires, comme un paquet chiffré)
    chunks = split_chunks(paquet, 64 * 1024)
    liste = build_liste(chunks)
    digest = root_of(liste)
    print(f"Paquet            : {len(paquet)} octets en {len(chunks)} chunks de 64 KB")
    print(f"Liste             : {len(liste)} empreintes de {HASH_LEN} octets")
    print(f"Digest (manifeste): {digest.hex()}")
    print(f"Digest en flux    : {'identique' if compute_digest_stream(chunks) == digest else 'DIFFÉRENT !'}")
    print(f"Liste vide        : {root_of([]).hex()}")
    print(f"Diffusé en plus   : {len(liste) * HASH_LEN} octets (1 empreinte de 32 o par chunk)")
