#!/usr/bin/env python3
# =============================================================================
#  SIGNATURE DU MANIFESTE — ECDSA P-256 avec SHA-256   (côté OEM)
# =============================================================================
#
#  Prérequis :  pip install cryptography
#  Lancer   :  python signature.py        (petite démo : clés, manifeste, signature)
#
#  Rôle dans le protocole (Phase 1, OEM) :
#     1. une seule fois : le constructeur génère sa paire de clés ECDSA P-256 ;
#        la clé PRIVÉE reste chez lui (coffre sécurisé / HSM), la clé PUBLIQUE est
#        installée dans chaque véhicule à l'usine ;
#     2. à chaque campagne : il construit le manifeste (racine Merkle + entrées),
#        le sérialise, puis le SIGNE avec sa clé privée ;
#     3. le manifeste et sa signature sont diffusés avec la mise à jour.
#  La vérification (côté véhicule) est dans
#  TCU/Verification_signature/EcdsaP256/verification_signature.py.
#
#  ECDSA en bref :
#     - courbe P-256 (NIST, aussi appelée secp256r1 / prime256v1) : sécurité ~128 bits,
#       même niveau qu'AES-128 ;
#     - clé privée d = nombre secret de 32 octets ; clé publique Q = d·G (un point
#       de la courbe, 65 octets non compressé) ; retrouver d à partir de Q est
#       impossible en pratique ;
#     - signer = calculer SHA-256(manifeste) puis, avec d et un nombre aléatoire
#       NEUF à chaque signature, produire deux nombres (r, s) ;
#     - la signature est donc DIFFÉRENTE à chaque fois, même pour le même manifeste,
#       mais toutes sont valides.
#
#  Formats de signature :
#     - DER (format standard X.509 / OpenSSL) : 70 à 72 octets, taille variable ;
#     - brut r || s : toujours 64 octets (2 x 32).
#
#  Les calculs sont faits par la bibliothèque `cryptography` (OpenSSL) : on
#  n'implémente PAS les mathématiques des courbes elliptiques nous-mêmes.
# =============================================================================

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

NOM_ALGO = "ECDSA P-256 (SHA-256)"
COURBE = ec.SECP256R1()
HASH = hashes.SHA256()
TAILLE_CLE_PRIVEE = 32            # octets
TAILLE_SIGNATURE_BRUTE = 64       # r || s


# -----------------------------------------------------------------------------
#  1. Clés (une seule fois, chez le constructeur)
# -----------------------------------------------------------------------------
def generer_cles():
    """Nouvelle paire de clés ECDSA P-256 -> (clé privée, clé publique)."""
    cle_privee = ec.generate_private_key(COURBE)
    return cle_privee, cle_privee.public_key()


def cle_publique_octets(cle_publique) -> bytes:
    """Clé publique telle qu'on l'installe dans le véhicule : point non compressé
    (0x04 || x || y), 65 octets."""
    return cle_publique.public_bytes(serialization.Encoding.X962,
                                     serialization.PublicFormat.UncompressedPoint)


def tailles_cle_publique(cle_publique) -> dict:
    """Taille de la clé publique dans les trois formats courants (octets)."""
    return {
        "non_compressee": len(cle_publique_octets(cle_publique)),               # 65
        "compressee": len(cle_publique.public_bytes(serialization.Encoding.X962,
                                                    serialization.PublicFormat.CompressedPoint)),   # 33
        "der": len(cle_publique.public_bytes(serialization.Encoding.DER,
                                             serialization.PublicFormat.SubjectPublicKeyInfo)),  # 91
    }


# -----------------------------------------------------------------------------
#  2. Signature (à chaque campagne)
# -----------------------------------------------------------------------------
def signer(cle_privee, manifeste_octets: bytes) -> bytes:
    """Signe les octets du manifeste. La bibliothèque calcule elle-même SHA-256(manifeste),
    puis la signature ECDSA. Renvoie la signature au format DER (70 à 72 octets)."""
    return cle_privee.sign(manifeste_octets, ec.ECDSA(HASH))


def signature_brute(signature_der: bytes) -> bytes:
    """Convertit une signature DER en format brut r || s (64 octets)."""
    r, s = decode_dss_signature(signature_der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


# -----------------------------------------------------------------------------
#  DÉMO
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import hashlib
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))       # OEM/Signature/manifeste.py
    from manifeste import construire_manifeste, serialiser

    cle_privee, cle_publique = generer_cles()
    t = tailles_cle_publique(cle_publique)
    print(f"{NOM_ALGO}")
    print(f"Clé privée        : {TAILLE_CLE_PRIVEE} octets (reste chez le constructeur)")
    print(f"Clé publique      : {t['non_compressee']} o non compressée | {t['compressee']} o compressée "
          f"| {t['der']} o DER  (installée dans le véhicule)")
    for n in (10, 50, 100):
        m = serialiser(construire_manifeste(n))
        sig = signer(cle_privee, m)
        print(f"Manifeste {n:>3} entrées : {len(m):>6} octets | SHA-256 {hashlib.sha256(m).hexdigest()[:16]}... "
              f"| signature {len(sig)} o DER ({len(signature_brute(sig))} o brut)")
    m = serialiser(construire_manifeste(10))
    print(f"Même manifeste signé deux fois -> signatures identiques ? {signer(cle_privee, m) == signer(cle_privee, m)} "
          f"(normal : ECDSA tire un nombre aléatoire à chaque signature)")
