#!/usr/bin/env python3
# =============================================================================
#  VÉRIFICATION DE LA SIGNATURE DU MANIFESTE — ECDSA P-256 / SHA-256   (côté TCU)
# =============================================================================
#
#  Prérequis :  pip install cryptography
#  Lancer   :  python verification_signature.py --entrees 50                (après signature.py)
#              python verification_signature.py --entrees 50 --repeter 1000 (pour le moniteur)
#
#  Rôle dans le protocole (véhicule) — c'est la PREMIÈRE vérification faite :
#     1. le véhicule lit le manifeste et sa signature (donnees/oem/manifestes/) ;
#     2. il vérifie la signature avec la clé publique du constructeur, installée à
#        l'usine (donnees/vehicule/cles/, 65 octets) ;
#     3. signature valide -> il fait confiance au manifeste, donc à la racine du digest,
#        et passe à la vérification des chunks puis au déchiffrement ;
#        signature invalide -> toute la mise à jour est rejetée ;
#     4. anti-rejeu : une signature VALIDE sur un ANCIEN manifeste reste valide
#        mathématiquement ; c'est la comparaison des versions qui l'écarte.
#
#  La signature est produite dans OEM/Signature/EcdsaP256/signature.py.
#  COURBE et HASH doivent être IDENTIQUES dans les deux fichiers.
# =============================================================================

import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

NOM_ALGO = "ECDSA P-256 (SHA-256)"
COURBE = ec.SECP256R1()
HASH = hashes.SHA256()


class SignatureError(Exception):
    """Signature invalide : manifeste modifié, signature modifiée ou mauvaise clé."""


class RejeuError(Exception):
    """Signature valide, mais manifeste plus ancien que la version déjà installée."""


def charger_cle_publique(octets: bytes):
    """Reconstruit la clé publique à partir de ses 65 octets (point non compressé).
    Lève ValueError si ce n'est pas un point valide de la courbe P-256."""
    return ec.EllipticCurvePublicKey.from_encoded_point(COURBE, octets)


def verifier(cle_publique, manifeste_octets: bytes, signature: bytes) -> bool:
    """True si la signature (DER) correspond au manifeste et à la clé publique."""
    try:
        cle_publique.verify(signature, manifeste_octets, ec.ECDSA(HASH))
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
    main_verification_signature("ecdsa_p256")
