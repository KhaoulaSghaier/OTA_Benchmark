#!/usr/bin/env python3
# =============================================================================
#  VÉRIFICATION DE LA SIGNATURE DU MANIFESTE — Ed25519   (côté TCU)
# =============================================================================
#
#  Prérequis :  pip install cryptography
#  Lancer   :  python verification_signature.py --entrees 50                (après signature.py)
#              python verification_signature.py --entrees 50 --repeter 1000 (pour le moniteur)
#
#  Même rôle et même interface que TCU/Verification_signature/EcdsaP256/ :
#     1. vérifier la signature avec la clé publique installée à l'usine (32 octets) ;
#     2. seulement ensuite, lire le manifeste ;
#     3. refuser un manifeste dont la version n'est pas plus récente (anti-rejeu).
# =============================================================================

import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

NOM_ALGO = "Ed25519"
TAILLE_CLE_PUBLIQUE = 32
TAILLE_SIGNATURE = 64


class SignatureError(Exception):
    """Signature invalide : manifeste modifié, signature modifiée ou mauvaise clé."""


class RejeuError(Exception):
    """Signature valide, mais manifeste plus ancien que la version déjà installée."""


def charger_cle_publique(octets: bytes):
    """Reconstruit la clé publique à partir de ses 32 octets bruts."""
    if len(octets) != TAILLE_CLE_PUBLIQUE:
        raise ValueError(f"une clé publique Ed25519 fait {TAILLE_CLE_PUBLIQUE} octets")
    return Ed25519PublicKey.from_public_bytes(octets)


def verifier(cle_publique, manifeste_octets: bytes, signature: bytes) -> bool:
    """True si la signature (64 octets) correspond au manifeste et à la clé publique."""
    if len(signature) != TAILLE_SIGNATURE:
        return False
    try:
        cle_publique.verify(signature, manifeste_octets)
        return True
    except InvalidSignature:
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
    main_verification_signature("ed25519")
