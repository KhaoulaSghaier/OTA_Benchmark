#!/usr/bin/env python3
# =============================================================================
#  CONFIGURATION COMMUNE DU PROJET OTA — utilisée par TOUS les scripts
# =============================================================================
#
#  Un seul endroit pour les entrées du document de la prof : si une valeur change,
#  elle change pour AES-128, AES-256 et le Merkle tree en même temps.
#
#  Organisation du projet :
#     Projet_OTA/
#       config.py                 <- ce fichier
#       pipeline_ota.py           <- démo de bout en bout (OEM -> diffusion -> véhicule)
#       lancer_tout.py            <- lance les automatisations avec le même N + comparaison globale
#       OEM/
#         Chiffrement/            chiffrement.py + automatisation.py
#           Aes128/  Aes256/  Chacha20Poly1305/
#         Hash/                   construction_*.py + automatisation.py
#           MerkleTree/  ChaineHash/
#         resultats/csv|plots/    résultats des briques côté OEM
#         Signature/              manifeste.py (format commun) ; signature.py
#           EcdsaP256/
#       TCU/
#         Dechiffrement/          dechiffrement.py
#           Aes128/  Aes256/  Chacha20Poly1305/
#         Verification_hash/      verification_*.py
#           MerkleTree/  ChaineHash/
#         Verification_signature/ verification_signature.py
#           EcdsaP256/
#         resultats/csv|plots/    résultats des briques côté TCU
#       Reports/                  comparaisons globales et rapport de stage
# =============================================================================

import importlib.util
import sys
from pathlib import Path

# ---------------------------------------------------------------- entrées du document
KB = 1024
MB = 1024 * 1024
CHUNK_SIZES = [4 * KB, 16 * KB, 64 * KB, 256 * KB]      # chunk size
PACKAGE_SIZES = [1 * MB, 4 * MB, 16 * MB, 64 * MB]      # package size
TAG_LEN = 16                                            # tag AES-GCM (fixe)
HASH = "SHA-256"                                        # hash du Merkle tree (fixe)
NB_ENTREES_MANIFESTE = [10, 50, 100]                    # manifest size / number of entries (signature)

# ---------------------------------------------------------------- campagne OTA fictive
CAMPAIGN_ID = b"OTA-CAMPAIGN-001"                       # 16 octets
VERSION = 1

# ---------------------------------------------------------------- dossiers
RACINE_PROJET = Path(__file__).resolve().parent
DOSSIER_OEM = RACINE_PROJET / "OEM"
DOSSIER_TCU = RACINE_PROJET / "TCU"
DOSSIER_REPORTS = RACINE_PROJET / "Reports"


# ---------------------------------------------------------------- dossiers de résultats
#  Chaque brique range ses CSV et ses graphiques de son côté du protocole :
#     OEM/resultats/csv/<brique>/    +  OEM/resultats/plots/<brique>/
#  `sous_dossier` sert à la matrice digest × chiffrement (ex. "merkle-aes256").
def dossier_csv(brique: str, sous_dossier: str | None = None) -> Path:
    """Dossier des CSV d'une brique (OEM)."""
    chemin = DOSSIER_OEM / "resultats" / "csv" / brique
    return chemin / sous_dossier if sous_dossier else chemin


def dossier_plots(brique: str, sous_dossier: str | None = None) -> Path:
    """Dossier des graphiques d'une brique (OEM)."""
    chemin = DOSSIER_OEM / "resultats" / "plots" / brique
    return chemin / sous_dossier if sous_dossier else chemin


def charger_module(chemin_relatif: str, nom_unique: str):
    """Charge un fichier .py du projet sous un nom unique.
    Utile car OEM/Chiffrement/Aes128/chiffrement.py et OEM/Chiffrement/Aes256/chiffrement.py
    portent le même nom :
    on peut ainsi les utiliser dans le même programme sans confusion."""
    if nom_unique in sys.modules:
        return sys.modules[nom_unique]
    chemin = RACINE_PROJET / chemin_relatif
    spec = importlib.util.spec_from_file_location(nom_unique, chemin)
    module = importlib.util.module_from_spec(spec)
    sys.modules[nom_unique] = module
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------- registre des briques
#  Les briques de CHIFFREMENT exposent toutes la même API :
#      generate_cek(), new_header(), encrypt_package(), encrypt_chunk(), NOM_ALGO
#  Les briques de DIGEST exposent toutes :
#      split_chunks(), <construction de la brique>, IntegrityError
#  Ce registre permet de les appeler par un nom court, sans connaître le chemin :
#  c'est lui qui rend possibles les combinaisons "un digest × un chiffrement",
#  qui ne serviront qu'au Stage 2 (latence de bout en bout).
#
#  Pour ajouter une brique : le dossier + ses deux fichiers, puis une ligne ici.
BRIQUES_CHIFFREMENT = {
    "aes128":   ("OEM/Chiffrement/Aes128/chiffrement.py",
                 "TCU/Dechiffrement/Aes128/dechiffrement.py"),
    "aes256":   ("OEM/Chiffrement/Aes256/chiffrement.py",
                 "TCU/Dechiffrement/Aes256/dechiffrement.py"),
    "chacha20": ("OEM/Chiffrement/Chacha20Poly1305/chiffrement.py",
                 "TCU/Dechiffrement/Chacha20Poly1305/dechiffrement.py"),
}

BRIQUES_DIGEST = {
    "merkle":   ("OEM/Hash/MerkleTree/construction_merkle.py",
                 "TCU/Verification_hash/MerkleTree/verification_merkle.py"),
    "chaine":   ("OEM/Hash/ChaineHash/construction_chaine.py",
                 "TCU/Verification_hash/ChaineHash/verification_chaine.py"),
}

# Les briques de SIGNATURE du manifeste exposent toutes :
#      generer_cles(), signer(), cle_publique_octets(), tailles_cle_publique(), NOM_ALGO
#   et côté TCU : charger_cle_publique(), verifier(), verifier_manifeste(), SignatureError
#  Le format du manifeste est commun : OEM/Signature/manifeste.py
BRIQUES_SIGNATURE = {
    "ecdsa_p256": ("OEM/Signature/EcdsaP256/signature.py",
                   "TCU/Verification_signature/EcdsaP256/verification_signature.py"),
}

NOMS_ALGO = {  # nom court -> libellé lisible (utilisé dans les messages et rapports)
    "aes128": "AES-128-GCM", "aes256": "AES-256-GCM", "chacha20": "ChaCha20-Poly1305",
    "ecdsa_p256": "ECDSA P-256",
}


def charger_chiffrement(nom: str):
    """Charge la brique de chiffrement `nom` -> (module chiffrement, module dechiffrement)."""
    if nom not in BRIQUES_CHIFFREMENT:
        raise KeyError(f"brique de chiffrement inconnue : {nom!r} "
                       f"(connues : {', '.join(sorted(BRIQUES_CHIFFREMENT))})")
    chiff, dechiff = BRIQUES_CHIFFREMENT[nom]
    return (charger_module(chiff, f"{nom}_chiffrement"),
            charger_module(dechiff, f"{nom}_dechiffrement"))


def charger_digest(nom: str):
    """Charge la brique de digest `nom` -> (module construction, module verification)."""
    if nom not in BRIQUES_DIGEST:
        raise KeyError(f"brique de digest inconnue : {nom!r} "
                       f"(connues : {', '.join(sorted(BRIQUES_DIGEST))})")
    constr, verif = BRIQUES_DIGEST[nom]
    return (charger_module(constr, f"{nom}_construction"),
            charger_module(verif, f"{nom}_verification"))


def charger_signature(nom: str):
    """Charge la brique de signature `nom` -> (module signature, module verification)."""
    if nom not in BRIQUES_SIGNATURE:
        raise KeyError(f"brique de signature inconnue : {nom!r} "
                       f"(connues : {', '.join(sorted(BRIQUES_SIGNATURE))})")
    sig, verif = BRIQUES_SIGNATURE[nom]
    return (charger_module(sig, f"{nom}_signature"),
            charger_module(verif, f"{nom}_verification"))


def classe_aead(module):
    """Classe AEAD exportée par un module de chiffrement (AESGCM ou ChaCha20Poly1305).
    Les deux ont la même interface : .encrypt(nonce, data, aad) / .decrypt(...) et
    lèvent InvalidTag. Cette fonction évite d'écrire le nom de la classe en dur."""
    for nom in ("AESGCM", "ChaCha20Poly1305"):
        if hasattr(module, nom):
            return getattr(module, nom)
    raise AttributeError(f"{module.__name__} n'exporte ni AESGCM ni ChaCha20Poly1305")
