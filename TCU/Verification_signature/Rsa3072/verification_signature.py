#!/usr/bin/env python3
# =============================================================================
#  VÉRIFICATION DE LA SIGNATURE DU MANIFESTE — RSA-3072 (PSS) / SHA-256   (côté TCU)
# =============================================================================
#
#  Prérequis :  pip install cryptography
#  Lancer   :  python verification_signature.py --entrees 50                (après signature.py)
#              python verification_signature.py --entrees 50 --repeter 1000 (pour le moniteur)
#
#  Rôle dans le protocole (véhicule) — c'est la PREMIÈRE vérification faite :
#     1. le véhicule lit le manifeste et sa signature (donnees/oem/manifestes/) ;
#     2. il vérifie la signature avec la clé publique du constructeur, installée à
#        l'usine (donnees/vehicule/cles/, 422 octets en DER) ;
#     3. signature valide -> il fait confiance au manifeste, donc à la racine du digest,
#        et passe à la vérification des chunks puis au déchiffrement ;
#        signature invalide -> toute la mise à jour est rejetée ;
#     4. anti-rejeu : une signature VALIDE sur un ANCIEN manifeste reste valide
#        mathématiquement ; c'est la comparaison des versions qui l'écarte.
#  Vérifier une signature RSA est RAPIDE (exposant public e = 65537, petit) : bien
#  plus que la signer, et plus rapide que la vérification ECDSA.
#
#  La signature est produite dans OEM/Signature/Rsa3072/signature.py.
#  TAILLE_CLE_BITS, HASH, TAILLE_SEL et le schéma PSS doivent être IDENTIQUES dans
#  les deux fichiers.
# =============================================================================

import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

NOM_ALGO = "RSA-3072 PSS (SHA-256)"
TAILLE_CLE_BITS = 3072
HASH = hashes.SHA256()
TAILLE_SEL = 32
TAILLE_SIGNATURE = TAILLE_CLE_BITS // 8      # 384 octets


class SignatureError(Exception):
    """Signature invalide : manifeste modifié, signature modifiée ou mauvaise clé."""


class RejeuError(Exception):
    """Signature valide, mais manifeste plus ancien que la version déjà installée."""


def _padding():
    return padding.PSS(mgf=padding.MGF1(HASH), salt_length=TAILLE_SEL)


def charger_cle_publique(octets: bytes):
    """Reconstruit la clé publique à partir de ses octets (DER SubjectPublicKeyInfo).
    Lève ValueError si ce n'est pas une clé publique RSA de 3072 bits."""
    cle = serialization.load_der_public_key(octets)
    if not isinstance(cle, rsa.RSAPublicKey) or cle.key_size != TAILLE_CLE_BITS:
        raise ValueError(f"une clé publique RSA de {TAILLE_CLE_BITS} bits est attendue")
    return cle


def verifier(cle_publique, manifeste_octets: bytes, signature: bytes) -> bool:
    """True si la signature (384 octets) correspond au manifeste et à la clé publique."""
    if len(signature) != TAILLE_SIGNATURE:
        return False
    try:
        cle_publique.verify(signature, manifeste_octets, _padding(), HASH)
        return True
    except (InvalidSignature, ValueError):
        return False


def verifier_manifeste(cle_publique, manifeste_octets: bytes, signature: bytes,
                       version_installee: int = 0) -> dict:
    """Ce que fait le véhicule : vérifie la signature PUIS la version.
    Renvoie le manifeste lu si tout est bon ; lève SignatureError ou RejeuError sinon."""
    if not verifier(cle_publique, manifeste_octets, signature):
        raise SignatureError("signature invalide : mise à jour rejetée")
    manifeste = json.loads(manifeste_octets.decode("utf-8"))     # lu seulement APRÈS vérification
    if manifeste["version"] <= version_installee:
        raise RejeuError(f"version {manifeste['version']} <= version installée {version_installee} : "
                         f"rejeu d'un ancien manifeste")
    return manifeste


# -----------------------------------------------------------------------------
#  PROGRAMME : étape TCU « vérification de la signature » (lit dans donnees/)
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))      # TCU/etapes_tcu.py
    from etapes_tcu import main_verification_signature
    main_verification_signature("rsa_3072")
