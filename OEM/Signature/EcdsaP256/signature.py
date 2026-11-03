#!/usr/bin/env python3
# =============================================================================
#  SIGNATURE DU MANIFESTE — ECDSA P-256 avec SHA-256   (côté OEM)
# =============================================================================
#
#  Prérequis :  pip install cryptography
#  Lancer   :  python signature.py --entrees 50                 (manifeste seul)
#              python signature.py --entrees 50 --repeter 1000  (pour le moniteur)
#              python signature.py --entrees 10 --chiffrement aes128 --digest merkle \
#                                  --paquet 4 --chunk 64        (manifeste d'une vraie campagne)
#
#  Rôle dans le protocole (OEM) :
#     1. une seule fois : le constructeur génère sa paire de clés ECDSA P-256 ;
#        la clé PRIVÉE reste chez lui (donnees/oem/cles/, un HSM en vrai), la clé
#        PUBLIQUE est installée dans chaque véhicule à l'usine (donnees/vehicule/cles/) ;
#     2. à chaque campagne : il construit le manifeste (OEM/Signature/manifeste.py),
#        le sérialise, puis le SIGNE avec sa clé privée ;
#     3. manifeste + signature sont écrits dans donnees/oem/manifestes/ (diffusés).
#  La vérification (véhicule) est dans
#  TCU/Verification_signature/EcdsaP256/verification_signature.py.
#
#  ECDSA en bref :
#     - courbe P-256 (NIST, secp256r1) : sécurité ~128 bits, comme AES-128 ;
#     - clé privée = nombre secret de 32 octets ; clé publique = point de la courbe
#       (65 octets non compressé) ; retrouver la privée à partir de la publique est
#       impossible en pratique ;
#     - signer = SHA-256(manifeste) puis, avec la clé privée et un nombre aléatoire
#       NEUF à chaque fois, produire (r, s) : deux signatures du même manifeste
#       sont différentes, toutes deux valides.
#  Formats de signature : DER (standard, 72 octets au maximum, ~71 en moyenne,
#  taille variable) ou brut r || s (toujours 64 octets).
#  Les calculs sont faits par la bibliothèque `cryptography` (OpenSSL).
# =============================================================================

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

NOM_ALGO = "ECDSA P-256 (SHA-256)"
COURBE = ec.SECP256R1()
HASH = hashes.SHA256()
TAILLE_CLE_PRIVEE = 32            # octets
TAILLE_SIGNATURE_BRUTE = 64       # r || s
TAILLE_SIGNATURE_MAX = 72         # DER, au maximum


# -----------------------------------------------------------------------------
#  1. Clés (une seule fois, chez le constructeur)
# -----------------------------------------------------------------------------
def generer_cles():
    """Nouvelle paire de clés ECDSA P-256 -> (clé privée, clé publique)."""
    cle_privee = ec.generate_private_key(COURBE)
    return cle_privee, cle_privee.public_key()


def cle_privee_pem(cle_privee) -> bytes:
    """Clé privée au format PEM PKCS#8 (sauvegarde côté OEM)."""
    return cle_privee.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())


def charger_cle_privee_pem(pem: bytes):
    """Relit la clé privée sauvegardée -> (clé privée, clé publique)."""
    cle = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(cle, ec.EllipticCurvePrivateKey):
        raise ValueError("ce fichier ne contient pas une clé privée ECDSA")
    return cle, cle.public_key()


def cle_publique_octets(cle_publique) -> bytes:
    """Clé publique telle qu'on l'installe dans le véhicule : point non compressé
    (0x04 || x || y), 65 octets."""
    return cle_publique.public_bytes(serialization.Encoding.X962,
                                     serialization.PublicFormat.UncompressedPoint)


def tailles_cle_publique(cle_publique) -> dict:
    """Taille de la clé publique dans les formats courants (octets)."""
    return {
        "brute": len(cle_publique_octets(cle_publique)),                         # 65
        "compressee": len(cle_publique.public_bytes(serialization.Encoding.X962,
                                                    serialization.PublicFormat.CompressedPoint)),   # 33
        "der": len(cle_publique.public_bytes(serialization.Encoding.DER,
                                             serialization.PublicFormat.SubjectPublicKeyInfo)),  # 91
    }


# -----------------------------------------------------------------------------
#  2. Signature (à chaque campagne)
# -----------------------------------------------------------------------------
def signer(cle_privee, manifeste_octets: bytes) -> bytes:
    """Signe les octets du manifeste (la bibliothèque calcule SHA-256 puis ECDSA).
    Renvoie la signature au format DER (72 octets au maximum)."""
    return cle_privee.sign(manifeste_octets, ec.ECDSA(HASH))


def signature_brute(signature_der: bytes) -> bytes:
    """Convertit une signature DER en format brut r || s (64 octets)."""
    r, s = decode_dss_signature(signature_der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


# -----------------------------------------------------------------------------
#  PROGRAMME : étape OEM « signature du manifeste » (lit/écrit dans donnees/)
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))      # OEM/etapes_oem.py
    from etapes_oem import main_signature
    main_signature("ecdsa_p256")
