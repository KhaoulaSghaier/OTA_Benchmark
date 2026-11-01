#!/usr/bin/env python3
# =============================================================================
#  VÉRIFICATION DE LA SIGNATURE DU MANIFESTE — ECDSA P-256 / SHA-256   (côté TCU)
# =============================================================================
#
#  Prérequis :  pip install cryptography
#  Lancer   :  python verification_signature.py   (démo : vérification + attaques)
#
#  Rôle dans le protocole (véhicule) — c'est la PREMIÈRE vérification faite :
#     1. le véhicule reçoit le manifeste et sa signature ;
#     2. il vérifie la signature avec la clé publique du constructeur, installée à
#        l'usine (65 octets) ;
#     3. signature valide -> il fait confiance au manifeste, donc à la racine Merkle,
#        et passe à la vérification des chunks (TCU/Verification_hash/) puis au
#        déchiffrement (TCU/Dechiffrement/) ;
#        signature invalide -> toute la mise à jour est rejetée.
#     4. contrôle anti-rejeu : une signature VALIDE sur un ANCIEN manifeste reste
#        valide mathématiquement ; c'est la comparaison des versions qui l'écarte.
#
#  La signature est produite dans OEM/Signature/EcdsaP256/signature.py.
#  COURBE et HASH doivent être IDENTIQUES dans les deux fichiers.
# =============================================================================

import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

NOM_ALGO = "ECDSA P-256 (SHA-256)"
COURBE = ec.SECP256R1()
HASH = hashes.SHA256()

# manifeste.py (format commun) est dans OEM/Signature/
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "OEM" / "Signature"))
from manifeste import lire  # noqa: E402


class SignatureError(Exception):
    """Signature invalide : manifeste modifié, signature modifiée ou mauvaise clé."""


class RejeuError(Exception):
    """Signature valide, mais manifeste plus ancien que la version déjà installée."""


# -----------------------------------------------------------------------------
#  Clé publique installée à l'usine
# -----------------------------------------------------------------------------
def charger_cle_publique(octets: bytes):
    """Reconstruit la clé publique à partir de ses 65 octets (point non compressé).
    Lève ValueError si ce n'est pas un point valide de la courbe P-256."""
    return ec.EllipticCurvePublicKey.from_encoded_point(COURBE, octets)


# -----------------------------------------------------------------------------
#  Vérification
# -----------------------------------------------------------------------------
def verifier(cle_publique, manifeste_octets: bytes, signature: bytes) -> bool:
    """True si la signature (DER) correspond au manifeste et à la clé publique.
    La bibliothèque recalcule elle-même SHA-256(manifeste)."""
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
    manifeste = lire(manifeste_octets)                    # lu seulement APRÈS vérification
    if manifeste["version"] <= version_installee:
        raise RejeuError(f"version {manifeste['version']} <= version installée {version_installee} : "
                         f"rejeu d'un ancien manifeste")
    return manifeste


# -----------------------------------------------------------------------------
#  DÉMO (utilise la partie OEM seulement pour fabriquer un manifeste signé)
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import json
    racine = Path(__file__).resolve().parents[3]
    sys.path.insert(0, str(racine / "OEM" / "Signature" / "EcdsaP256"))
    from signature import generer_cles, signer, cle_publique_octets
    from manifeste import construire_manifeste, serialiser

    # Usine : la clé publique du constructeur est installée dans le véhicule
    cle_privee, cle_pub = generer_cles()
    cle_vehicule = charger_cle_publique(cle_publique_octets(cle_pub))
    VERSION_INSTALLEE = 6

    # Constructeur : manifeste version 7, 50 entrées, signé
    m = serialiser(construire_manifeste(50, version=7))
    sig = signer(cle_privee, m)

    lu = verifier_manifeste(cle_vehicule, m, sig, VERSION_INSTALLEE)
    print(f"{NOM_ALGO} — manifeste v{lu['version']} ({lu['nombre_entrees']} entrées) : ACCEPTÉ")

    def attaque(nom, data, s, cle=cle_vehicule):
        try:
            verifier_manifeste(cle, data, s, VERSION_INSTALLEE)
            print(f"  {nom:<40} NON détectée !")
        except (SignatureError, RejeuError) as e:
            print(f"  {nom:<40} détectée -> {e}")

    print("Attaques :")
    b = bytearray(m); b[len(b) // 2] ^= 1
    attaque("1 bit du manifeste modifié", bytes(b), sig)
    faux = json.loads(m); faux["racine_merkle"] = "00" * 32
    attaque("racine Merkle remplacée", serialiser(faux), sig)
    s2 = bytearray(sig); s2[-1] ^= 1
    attaque("signature modifiée", m, bytes(s2))
    pirate, _ = generer_cles()
    attaque("manifeste signé par la clé d'un pirate", m, signer(pirate, m))
    autre = serialiser(construire_manifeste(50, version=8))
    attaque("signature d'un autre manifeste", autre, sig)
    ancien = serialiser(construire_manifeste(50, version=5))
    attaque("ancien manifeste v5 (signature valide)", ancien, signer(cle_privee, ancien))
