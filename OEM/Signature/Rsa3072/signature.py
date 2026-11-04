#!/usr/bin/env python3
# =============================================================================
#  SIGNATURE DU MANIFESTE — RSA-3072 (RSASSA-PSS) avec SHA-256   (côté OEM)
# =============================================================================
#
#  Prérequis :  pip install cryptography
#  Lancer   :  python signature.py --entrees 50                 (manifeste seul)
#              python signature.py --entrees 50 --repeter 100   (pour le moniteur)
#              python signature.py --entrees 10 --chiffrement aes128 --digest merkle \
#                                  --paquet 4 --chunk 64        (manifeste d'une vraie campagne)
#
#  Rôle dans le protocole (OEM) :
#     1. une seule fois : le constructeur génère sa paire de clés RSA-3072 ;
#        la clé PRIVÉE reste chez lui (donnees/oem/cles/, un HSM en vrai), la clé
#        PUBLIQUE est installée dans chaque véhicule à l'usine (donnees/vehicule/cles/) ;
#     2. à chaque campagne : il construit le manifeste (OEM/Signature/manifeste.py),
#        le sérialise, puis le SIGNE avec sa clé privée ;
#     3. manifeste + signature sont écrits dans donnees/oem/manifestes/ (diffusés).
#  La vérification (véhicule) est dans
#  TCU/Verification_signature/Rsa3072/verification_signature.py.
#
#  RSA en bref :
#     - clé publique = (n, e) : n est un module de 3072 bits (384 octets), produit de
#       deux grands nombres premiers secrets ; e = 65537 (exposant public usuel) ;
#     - clé privée d (3072 bits aussi) : la retrouver à partir de (n, e) revient à
#       factoriser n, impossible en pratique ; sécurité ~128 bits, comme ECDSA P-256
#       et AES-128 (c'est pourquoi on prend 3072 bits et non 2048) ;
#     - signer = SHA-256(manifeste), encodé avec le schéma PSS, puis élevé à la
#       puissance d modulo n : opération LENTE (grand exposant) ;
#     - vérifier = élever la signature à la puissance e modulo n : opération RAPIDE
#       (e est petit), plus rapide que la vérification ECDSA.
#  Schéma : RSASSA-PSS (RFC 8017) avec SHA-256, MGF1-SHA-256 et un sel de 32 octets
#  (recommandé par la norme NIST FIPS 186-5). Le sel est ALÉATOIRE : comme pour ECDSA,
#  deux signatures du même manifeste sont différentes, toutes deux valides.
#  Formats : signature de 384 octets, toujours (la taille du module) ; clé publique
#  de 422 octets en DER SubjectPublicKeyInfo (installée dans le véhicule).
#  Les calculs sont faits par la bibliothèque `cryptography` (OpenSSL).
# =============================================================================

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

NOM_ALGO = "RSA-3072 PSS (SHA-256)"
TAILLE_CLE_BITS = 3072
EXPOSANT_PUBLIC = 65537
HASH = hashes.SHA256()
TAILLE_SEL = 32                              # octets (= taille de SHA-256)
TAILLE_CLE_PRIVEE = TAILLE_CLE_BITS // 8     # 384 octets (exposant privé d)
TAILLE_SIGNATURE = TAILLE_CLE_BITS // 8      # 384 octets, toujours
TAILLE_SIGNATURE_BRUTE = TAILLE_SIGNATURE    # RSA : la signature est déjà « brute »


def _padding():
    """PSS, MGF1-SHA-256, sel de 32 octets : IDENTIQUE dans verification_signature.py."""
    return padding.PSS(mgf=padding.MGF1(HASH), salt_length=TAILLE_SEL)


# -----------------------------------------------------------------------------
#  1. Clés (une seule fois, chez le constructeur)
# -----------------------------------------------------------------------------
def generer_cles():
    """Nouvelle paire de clés RSA-3072 -> (clé privée, clé publique)."""
    cle_privee = rsa.generate_private_key(public_exponent=EXPOSANT_PUBLIC, key_size=TAILLE_CLE_BITS)
    return cle_privee, cle_privee.public_key()


def cle_privee_pem(cle_privee) -> bytes:
    """Clé privée au format PEM PKCS#8 (sauvegarde côté OEM)."""
    return cle_privee.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())


def charger_cle_privee_pem(pem: bytes):
    """Relit la clé privée sauvegardée -> (clé privée, clé publique)."""
    cle = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(cle, rsa.RSAPrivateKey):
        raise ValueError("ce fichier ne contient pas une clé privée RSA")
    return cle, cle.public_key()


def cle_publique_octets(cle_publique) -> bytes:
    """Clé publique telle qu'on l'installe dans le véhicule : DER SubjectPublicKeyInfo
    (format X.509 standard), 422 octets."""
    return cle_publique.public_bytes(serialization.Encoding.DER,
                                     serialization.PublicFormat.SubjectPublicKeyInfo)


def tailles_cle_publique(cle_publique) -> dict:
    """Taille de la clé publique dans les formats courants (octets)."""
    return {
        "der": len(cle_publique_octets(cle_publique)),                                   # 422
        "pkcs1": len(cle_publique.public_bytes(serialization.Encoding.DER,
                                               serialization.PublicFormat.PKCS1)),        # 398
        "pem": len(cle_publique.public_bytes(serialization.Encoding.PEM,
                                             serialization.PublicFormat.SubjectPublicKeyInfo)),  # ~600
    }


# -----------------------------------------------------------------------------
#  2. Signature (à chaque campagne)
# -----------------------------------------------------------------------------
def signer(cle_privee, manifeste_octets: bytes) -> bytes:
    """Signe les octets du manifeste (la bibliothèque calcule SHA-256, l'encode en PSS
    puis applique la clé privée). Renvoie la signature : 384 octets."""
    return cle_privee.sign(manifeste_octets, _padding(), HASH)


def signature_brute(signature: bytes) -> bytes:
    """Même interface que la brique ECDSA : une signature RSA est déjà au format brut."""
    return signature


# -----------------------------------------------------------------------------
#  PROGRAMME : étape OEM « signature du manifeste » (lit/écrit dans donnees/)
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))      # OEM/etapes_oem.py
    from etapes_oem import main_signature
    main_signature("rsa_3072")
