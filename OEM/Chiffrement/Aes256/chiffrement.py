#!/usr/bin/env python3
# =============================================================================
#  CHIFFREMENT — AES-256-GCM d'un paquet OTA, chunk par chunk   (côté OEM)
# =============================================================================
#
#  Prérequis :  pip install cryptography
#  Lancer   :  python chiffrement.py        (petite démo de chiffrement)
#
#  Rôle dans le protocole (Phase 1, OEM) :
#     CEK tirée aléatoirement, C_payload = AEAD_CEK(paquet), chunk par chunk.
#     Les chunks CHIFFRÉS sont ensuite donnés à la brique de digest (OEM/Hash/).
#
#  Différence avec AES-128 : clé de 256 bits et 14 tours AES au lieu de 10
#  (un peu plus lent, marge de sécurité plus grande). Tout le reste est identique.
#
#  Vocabulaire :
#     Paquet : la mise à jour complète (firmware), ex. 64 MB
#     Chunk  : morceau de taille fixe du paquet, ex. 64 KB  (64 MB -> 1 024 chunks)
#     Tag    : 16 octets ajoutés à chaque chunk chiffré (authentification)
#
#  Le déchiffrement est dans dechiffrement.py. Les fonctions _nonce et _aad
#  doivent être IDENTIQUES dans les deux fichiers (c'est le "format" commun).
# =============================================================================

import os          # os.urandom : générateur aléatoire cryptographique du système
import struct      # struct.pack : entiers -> octets (format binaire fixe)
from dataclasses import dataclass

# AESGCM : implémentation AES-GCM de la bibliothèque "cryptography" (OpenSSL + AES-NI)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NOM_ALGO = "AES-256-GCM"
KEY_BITS = 256                 # taille de clé -> "AES-256"
KEY_LEN = KEY_BITS // 8        # en octets
TAG_LEN = 16                   # 16 octets = 128 bits -> taille du tag (fixée par le benchmark)
NONCE_LEN = 12                 # 96 bits, taille recommandée pour GCM
PREFIX_LEN = 4                 # nonce = 4 octets aléatoires + 8 octets de numéro de chunk


# -----------------------------------------------------------------------------
#  EN-TÊTE : informations PUBLIQUES envoyées au véhicule (dans le manifeste)
# -----------------------------------------------------------------------------
@dataclass
class Header:
    campaign_id: bytes   # identifiant de la campagne OTA (16 octets)
    version: int         # version du firmware (contre le rollback)
    nonce_prefix: bytes  # 4 octets aléatoires, tirés une fois par campagne
    chunk_size: int      # taille d'un chunk en clair, en octets
    n_chunks: int        # nombre total de chunks (contre la troncature)
    total_len: int       # taille exacte du firmware en clair


def generate_cek() -> bytes:
    """Nouvelle clé de contenu (CEK) aléatoire, une par campagne.
    (Elle sera ensuite protégée par CP-ABE, autre brique du projet.)"""
    return AESGCM.generate_key(bit_length=KEY_BITS)


def new_header(total_len: int, chunk_size: int, campaign_id: bytes, version: int) -> Header:
    """Prépare l'en-tête : calcule le nombre de chunks et tire le prefix du nonce."""
    if len(campaign_id) != 16:
        raise ValueError("campaign_id doit faire 16 octets")
    n = max(1, -(-total_len // chunk_size))              # division arrondie au-dessus
    return Header(campaign_id, version, os.urandom(PREFIX_LEN), chunk_size, n, total_len)


def _nonce(h: Header, i: int) -> bytes:
    """Nonce du chunk i (12 octets) = prefix (4 o) || numéro du chunk (8 o).
    Unique pour chaque chunk sous une même clé : règle absolue d'AES-GCM."""
    return h.nonce_prefix + struct.pack(">Q", i)


def _aad(h: Header, i: int) -> bytes:
    """Données associées du chunk i : authentifiées (dans le tag) mais pas chiffrées.
    campaign_id -> pas de mélange entre campagnes ; version -> pas de rollback ;
    index -> pas de permutation ; n_chunks -> pas de troncature."""
    return h.campaign_id + struct.pack(">IQQ", h.version, i, h.n_chunks)


# -----------------------------------------------------------------------------
#  CHIFFREMENT
# -----------------------------------------------------------------------------
def aes_gcm_chiffrer(cle: bytes, nonce: bytes, clair: bytes, aad: bytes = None) -> bytes:
    """Primitive brute : AES-GCM(clé, nonce, clair, aad) -> ciphertext || tag.
    Sert à rejouer les vecteurs de test officiels de GCM (automatisation, étape 1)."""
    if len(cle) != KEY_LEN:
        raise ValueError(f"{NOM_ALGO} attend une clé de {KEY_LEN} octets")
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"le nonce doit faire {NONCE_LEN} octets")
    return AESGCM(cle).encrypt(nonce, clair, aad or None)


def encrypt_chunk(aes: AESGCM, h: Header, i: int, chunk: bytes) -> bytes:
    """Chiffre UN chunk -> ciphertext (même taille que le chunk) || tag (16 octets)."""
    return aes.encrypt(_nonce(h, i), chunk, _aad(h, i))


def encrypt_package(cek: bytes, package: bytes, chunk_size: int,
                    campaign_id: bytes, version: int):
    """Découpe le firmware en chunks et chiffre chaque chunk séparément.
    Renvoie (header, liste des chunks chiffrés)."""
    if len(cek) != KEY_LEN:
        raise ValueError(f"la CEK doit faire {KEY_BITS} bits ({KEY_LEN} octets)")

    aes = AESGCM(cek)                                  # préparation de la clé faite UNE seule fois
    h = new_header(len(package), chunk_size, campaign_id, version)
    mv = memoryview(package)                           # découpage SANS copie mémoire

    # chunk i = octets [i*chunk_size, (i+1)*chunk_size[ ; le dernier peut être plus court
    chunks = [aes.encrypt(_nonce(h, i), mv[i * chunk_size:(i + 1) * chunk_size], _aad(h, i))
              for i in range(h.n_chunks)]
    return h, chunks


# -----------------------------------------------------------------------------
#  DÉMO
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    cek = generate_cek()
    firmware = os.urandom(1024 * 1024)                 # 1 MB de faux firmware
    h, ct = encrypt_package(cek, firmware, 16 * 1024, b"OTA-CAMPAIGN-001", version=7)
    print(f"Algorithme      : {NOM_ALGO} (clé de {KEY_BITS} bits)")
    print(f"Paquet en clair : {len(firmware)} octets")
    print(f"Découpage       : {h.n_chunks} chunks de {h.chunk_size} octets")
    print(f"Paquet chiffré  : {sum(map(len, ct))} octets (+{h.n_chunks} x {TAG_LEN} B de tags)")
    print(f"Chunk 0 (début) : {ct[0][:16].hex()}...")
