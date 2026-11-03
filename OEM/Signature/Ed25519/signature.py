#!/usr/bin/env python3
# =============================================================================
#  SIGNATURE DU MANIFESTE — Ed25519   (côté OEM)
# =============================================================================
#
#  Prérequis :  pip install cryptography
#  Lancer   :  python signature.py --entrees 50                 (manifeste seul)
#              python signature.py --entrees 50 --repeter 1000  (pour le moniteur)
#              python signature.py --entrees 10 --chiffrement chacha20 --digest merkle \
#                                  --paquet 4 --chunk 64        (manifeste d'une vraie campagne)
#
#  Même rôle et même interface que OEM/Signature/EcdsaP256/signature.py : seul
#  l'algorithme change, le manifeste (OEM/Signature/manifeste.py) est le même.
#
#  Ed25519 en bref :
#     - courbe Edwards25519, sécurité ~128 bits ;
#     - clé privée = graine de 32 octets ; clé publique = 32 octets ;
#     - signature = 64 octets, toujours la même taille ;
#     - DÉTERMINISTE : le même manifeste signé deux fois donne la même signature
#       (pas de nombre aléatoire à protéger, contrairement à ECDSA) ;
#     - on signe directement les octets du manifeste (Ed25519 « pur », qui hache
#       lui-même avec SHA-512), comme la norme RFC 8032 le prévoit.
#  La vérification (véhicule) est dans TCU/Verification_signature/Ed25519/.
# =============================================================================

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

NOM_ALGO = "Ed25519"
TAILLE_CLE_PRIVEE = 32           # graine privée brute
TAILLE_CLE_PUBLIQUE = 32         # clé publique brute
TAILLE_SIGNATURE_MAX = 64        # fixe


# -----------------------------------------------------------------------------
#  1. Clés (une seule fois, chez le constructeur)
# -----------------------------------------------------------------------------
def generer_cles():
    """Nouvelle paire de clés Ed25519 -> (clé privée, clé publique)."""
    sk = Ed25519PrivateKey.generate()
    return sk, sk.public_key()


def cle_privee_pem(sk) -> bytes:
    """Clé privée au format PEM PKCS#8 (sauvegarde côté OEM)."""
    return sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())


def charger_cle_privee_pem(pem: bytes):
    """Relit la clé privée sauvegardée -> (clé privée, clé publique)."""
    sk = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(sk, Ed25519PrivateKey):
        raise ValueError("ce fichier ne contient pas une clé privée Ed25519")
    return sk, sk.public_key()


def cle_publique_octets(pk) -> bytes:
    """Clé publique brute (32 octets), installée dans le véhicule."""
    return pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def tailles_cle_publique(pk) -> dict:
    """Taille de la clé publique dans les formats courants (octets)."""
    return {
        "brute": len(cle_publique_octets(pk)),                                            # 32
        "der": len(pk.public_bytes(serialization.Encoding.DER,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)),      # 44
        "pem": len(pk.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)),      # 113
    }


# -----------------------------------------------------------------------------
#  2. Signature (à chaque campagne)
# -----------------------------------------------------------------------------
def signer(sk, manifeste_octets: bytes) -> bytes:
    """Signe les octets du manifeste -> signature de 64 octets."""
    return sk.sign(manifeste_octets)


# -----------------------------------------------------------------------------
#  PROGRAMME : étape OEM « signature du manifeste » (lit/écrit dans donnees/)
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))      # OEM/etapes_oem.py
    from etapes_oem import main_signature
    main_signature("ed25519")
