#!/usr/bin/env python3
# =============================================================================
#  CONFIGURATION COMMUNE DU PROJET OTA — utilisée par TOUS les scripts
# =============================================================================
#
#  Un seul endroit pour les entrées du document de la prof : si une valeur change,
#  elle change pour toutes les briques en même temps.
#
#  Organisation du projet :
#     OTA_Benchmark/
#       config.py                 <- ce fichier (paramètres + registre des briques)
#       stockage.py               <- où sont rangés les fichiers échangés OEM -> TCU
#       pipeline_ota.py           <- démo de bout en bout (OEM -> diffusion -> véhicule)
#       OEM/                      <- côté constructeur
#         etapes_oem.py           programmes des étapes OEM (lisent/écrivent donnees/)
#         Chiffrement/            chiffrement.py           Aes128/ Aes256/ Chacha20Poly1305/
#         Hash/                   construction_*.py        MerkleTree/ MerkleTreeRootOnly/ ChaineHash/ FlatHashList/
#         Signature/              manifeste.py (format commun) + <Algo>/signature.py
#                                                          EcdsaP256/ Ed25519/ Rsa3072/
#       TCU/                      <- côté véhicule
#         etapes_tcu.py           programmes des étapes TCU (lisent donnees/)
#         Dechiffrement/          dechiffrement.py         Aes128/ Aes256/ Chacha20Poly1305/
#         Verification_hash/      verification_*.py        MerkleTree/ MerkleTreeRootOnly/ ChaineHash/ FlatHashList/
#                                 (MerkleTree = separate proofs ; MerkleTreeRootOnly = racine seule)
#         Verification_signature/ <Algo>/verification_signature.py   EcdsaP256/ Ed25519/ Rsa3072/
#       resource_monitoring/      moniteur de ressources de David + lancer_campagnes.sh
#       donnees/                  fichiers produits à l'exécution (ignoré par Git)
#
#  Il n'y a plus de script d'automatisation propre au projet : les répétitions
#  et les mesures de ressources sont faites par resource_monitoring/run_experiments.sh.
# =============================================================================

import importlib.util
import sys
from pathlib import Path

# ---------------------------------------------------------------- entrées du document
KB = 1024
MB = 1024 * 1024
CHUNK_SIZES_KB = [4, 16, 64, 256]                       # chunk size
PACKAGE_SIZES_MB = [1, 4, 16, 64]                       # package size
CHUNK_SIZES = [c * KB for c in CHUNK_SIZES_KB]
PACKAGE_SIZES = [p * MB for p in PACKAGE_SIZES_MB]
TAG_LEN = 16                                            # tag AEAD (fixe)
HASH = "SHA-256"                                        # fonction de hachage (fixe)
NB_ENTREES_MANIFESTE = [10, 50, 100]                    # manifest size / number of entries

# ---------------------------------------------------------------- campagne OTA fictive
CAMPAIGN_ID = b"OTA-CAMPAIGN-001"                       # 16 octets
VERSION = 1                                             # version de la mise à jour

# ---------------------------------------------------------------- dossiers
RACINE_PROJET = Path(__file__).resolve().parent
DOSSIER_OEM = RACINE_PROJET / "OEM"
DOSSIER_TCU = RACINE_PROJET / "TCU"


def charger_module(chemin_relatif: str, nom_unique: str):
    """Charge un fichier .py du projet sous un nom unique.
    Utile car OEM/Chiffrement/Aes128/chiffrement.py et OEM/Chiffrement/Aes256/chiffrement.py
    portent le même nom : on peut ainsi les utiliser dans le même programme sans confusion."""
    if nom_unique in sys.modules:
        return sys.modules[nom_unique]
    chemin = RACINE_PROJET / chemin_relatif
    spec = importlib.util.spec_from_file_location(nom_unique, chemin)
    module = importlib.util.module_from_spec(spec)
    sys.modules[nom_unique] = module
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------- registre des briques
#  Chaque brique = (fichier côté OEM, fichier côté TCU).
#  Pour ajouter une brique : le dossier + ses deux fichiers, puis une ligne ici.
#
#  CHIFFREMENT   OEM : NOM_ALGO, generate_cek(), encrypt_package(), encrypt_chunk()
#                TCU : NOM_ALGO, decrypt_package(), decrypt_chunk(), IntegrityError
#  DIGEST        OEM : HASH_LEN + construction propre à la brique
#                TCU : verify_package(chunks, preuves, digest, n), IntegrityError
#  SIGNATURE     OEM : NOM_ALGO, generer_cles(), signer(), cle_publique_octets(),
#                      tailles_cle_publique(), cle_privee_pem(), charger_cle_privee_pem()
#                TCU : NOM_ALGO, charger_cle_publique(), verifier(), verifier_manifeste(),
#                      SignatureError, RejeuError
BRIQUES_CHIFFREMENT = {
    "aes128":   ("OEM/Chiffrement/Aes128/chiffrement.py",
                 "TCU/Dechiffrement/Aes128/dechiffrement.py"),
    "aes256":   ("OEM/Chiffrement/Aes256/chiffrement.py",
                 "TCU/Dechiffrement/Aes256/dechiffrement.py"),
    "chacha20": ("OEM/Chiffrement/Chacha20Poly1305/chiffrement.py",
                 "TCU/Dechiffrement/Chacha20Poly1305/dechiffrement.py"),
}

BRIQUES_DIGEST = {
    "merkle":   ("OEM/Hash/MerkleTree/construction_merkle.py",                   # separate proofs
                 "TCU/Verification_hash/MerkleTree/verification_merkle.py"),
    "merkle_racine": ("OEM/Hash/MerkleTreeRootOnly/construction_merkle_racine.py",   # root only
                      "TCU/Verification_hash/MerkleTreeRootOnly/verification_merkle_racine.py"),
    "chaine":   ("OEM/Hash/ChaineHash/construction_chaine.py",
                 "TCU/Verification_hash/ChaineHash/verification_chaine.py"),
    "flat":     ("OEM/Hash/FlatHashList/construction_flat.py",
                 "TCU/Verification_hash/FlatHashList/verification_flat.py"),
}

BRIQUES_SIGNATURE = {
    "ecdsa_p256": ("OEM/Signature/EcdsaP256/signature.py",
                   "TCU/Verification_signature/EcdsaP256/verification_signature.py"),
    "ed25519":    ("OEM/Signature/Ed25519/signature.py",
                   "TCU/Verification_signature/Ed25519/verification_signature.py"),
    "rsa_3072":   ("OEM/Signature/Rsa3072/signature.py",
                   "TCU/Verification_signature/Rsa3072/verification_signature.py"),
}

NOMS_ALGO = {  # nom court -> libellé lisible (messages et rapports)
    "aes128": "AES-128-GCM", "aes256": "AES-256-GCM", "chacha20": "ChaCha20-Poly1305",
    "merkle": "Merkle tree SHA-256",
    "merkle_racine": "Merkle tree SHA-256 (root only)", "chaine": "Chaîne de hachage SHA-256",
    "flat": "Liste plate de hachages SHA-256",
    "ecdsa_p256": "ECDSA P-256", "ed25519": "Ed25519", "rsa_3072": "RSA-3072",
}


def _charger(registre: dict, genre: str, nom: str, cote: int):
    if nom not in registre:
        raise KeyError(f"brique de {genre} inconnue : {nom!r} (connues : {', '.join(sorted(registre))})")
    return charger_module(registre[nom][cote], f"{nom}_{'oem' if cote == 0 else 'tcu'}")


# Côté OEM seulement / côté TCU seulement (chaque programme ne charge que son côté)
def oem_chiffrement(nom):  return _charger(BRIQUES_CHIFFREMENT, "chiffrement", nom, 0)
def tcu_dechiffrement(nom): return _charger(BRIQUES_CHIFFREMENT, "chiffrement", nom, 1)
def oem_digest(nom):       return _charger(BRIQUES_DIGEST, "digest", nom, 0)
def tcu_digest(nom):       return _charger(BRIQUES_DIGEST, "digest", nom, 1)
def oem_signature(nom):    return _charger(BRIQUES_SIGNATURE, "signature", nom, 0)
def tcu_signature(nom):    return _charger(BRIQUES_SIGNATURE, "signature", nom, 1)


def classe_aead(module):
    """Classe AEAD exportée par un module de chiffrement (AESGCM ou ChaCha20Poly1305)."""
    for nom in ("AESGCM", "ChaCha20Poly1305"):
        if hasattr(module, nom):
            return getattr(module, nom)
    raise AttributeError(f"{module.__name__} n'exporte ni AESGCM ni ChaCha20Poly1305")
