#!/usr/bin/env python3
# =============================================================================
#  CP-ABE — OUTILS COMMUNS (OEM et TCU)
# =============================================================================
#
#  Comme stockage.py, ce module ne contient AUCUN secret : c'est la « bibliothèque »
#  partagée par l'autorité / l'OEM (Setup, KeyGen, Encrypt) et le véhicule (Decrypt).
#  Le côté TCU n'importe toujours rien de OEM/.
#
#  Rôle de CP-ABE dans le projet (enveloppe numérique, comme La Manna et al. 2021) :
#     - le firmware est chiffré par AES-GCM / ChaCha20-Poly1305 avec une clé CEK ;
#     - CP-ABE ne chiffre PAS le firmware : il chiffre un élément aléatoire R du
#       groupe GT sous la politique d'accès ; k = SHA-256(R) sert à envelopper la
#       CEK avec AES-256-GCM. Seul un véhicule dont les attributs satisfont la
#       politique retrouve R, donc k, donc la CEK.
#
#  Algorithmes (bibliothèque Charm-Crypto, schémas « asymétriques » de S. Agrawal) :
#     bsw07     Bethencourt-Sahai-Waters 2007 (arbre d'accès, schéma historique)
#     waters11  Waters 2011 (matrice LSSS, « petit univers » : attributs = entiers)
#     ac17      Agrawal-Chase 2017 = FAME (CCS 2017). AC17 et FAME sont LE MÊME schéma.
#     fabeo     Riepel-Wee 2022 = FABEO (CCS 2022), code des auteurs : cpabe_fabeo.py
#
#  Courbes (--courbe) : SS512 (symétrique, ~80 bits, celle de La Manna 2021),
#                       MNT224 (asymétrique), BN254 (asymétrique, défaut).
#
#  Fichiers (dans donnees/, ignoré par Git) :
#     donnees/cpabe/<algo>/<courbe>/cle_publique.bin                public (diffusé / usine)
#     donnees/oem/cpabe/<algo>/<courbe>/cle_maitre.bin               SECRET de l'autorité
#     donnees/vehicule/cpabe/<algo>/<courbe>/<N>attributs_<profil>.cle  clé du véhicule
#     donnees/cpabe/<algo>/<courbe>/<N>feuilles/chiffre_abe.bin      chiffré CP-ABE de R
#                                              /cek_enveloppee.bin   nonce + AES-GCM(CEK)
#                                              /politique.txt
#     donnees/oem/cpabe/<algo>/<courbe>/<N>feuilles.cek.sha256       contrôle (test)
#     donnees/tcu/cpabe/<algo>/<courbe>/<N>feuilles_<profil>.cek     CEK retrouvée
# =============================================================================

import base64
import hashlib
import struct
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parent
sys.path.insert(0, str(RACINE))
import stockage as S                                       # noqa: E402

COURBES = ["SS512", "MNT224", "BN254"]
COURBE_DEFAUT = "BN254"
FEUILLES = [1, 5, 10, 20, 30]           # nombre de feuilles de la politique (diagramme)
UNIVERS = 32                            # taille de l'univers d'attributs (Waters11) : attributs 1..32
ATTRIBUT_HORS_POLITIQUE = UNIVERS       # attribut d'un véhicule NON autorisé (jamais dans la politique)
PROFILS = ["autorise", "non_autorise"]

# Libellés « métier » des attributs numérotés (Waters11 impose des entiers ; on utilise
# les mêmes numéros pour les trois schémas pour que la comparaison soit équitable).
LIBELLES = ["MARQUE_X", "MODELE_21", "ECU_2247", "ECU_2248", "REGION_EU", "ANNEE_2024",
            "MOTORISATION_EV", "TCU_V3", "PAYS_FR", "FLOTTE_PRO"]

MESSAGE_INSTALLATION = """\
ERREUR : la bibliothèque Charm-Crypto n'est pas installée (elle nécessite GMP, PBC et OpenSSL).
  Sous Linux / WSL : ./installer_cpabe_linux.sh   (voir LISEZMOI_CPABE.md)
  Détail : {e}"""


#  nom court -> (libellé, module Charm, classe, paramètres du constructeur)
ALGOS = {
    "bsw07":    ("CP-ABE BSW07 (Bethencourt-Sahai-Waters 2007)",
                 "charm.schemes.abenc.bsw07", "BSW07", {}),
    "waters11": ("CP-ABE Waters11 (Waters 2011, LSSS)",
                 "charm.schemes.abenc.waters11", "Waters11", {"uni_size": UNIVERS}),
    "ac17":     ("CP-ABE AC17 / FAME (Agrawal-Chase 2017)",
                 "charm.schemes.abenc.ac17", "AC17CPABE", {"assump_size": 2}),
    "fabeo":    ("CP-ABE FABEO (Riepel-Wee 2022)",
                 "cpabe_fabeo", "FABEO22CPABE", {}),
}


def charger(algo: str, courbe: str):
    """-> (schéma Charm, groupe de couplage, GT, outil MSP). Message clair si Charm manque."""
    if algo not in ALGOS:
        sys.exit(f"ERREUR : algorithme CP-ABE inconnu {algo!r} (connus : {', '.join(ALGOS)})")
    if courbe not in COURBES:
        sys.exit(f"ERREUR : courbe inconnue {courbe!r} (connues : {', '.join(COURBES)})")
    try:
        import importlib
        from charm.toolbox.pairinggroup import PairingGroup, GT
        from charm.toolbox.msp import MSP
        _, mod, cls, params = ALGOS[algo]
        classe = getattr(importlib.import_module(mod), cls)
    except Exception as e:                                  # ImportError, libpbc absente...
        sys.exit(MESSAGE_INSTALLATION.format(e=e))
    group = PairingGroup(courbe)
    return classe(group, **params), group, GT, MSP(group, verbose=False)


# -----------------------------------------------------------------------------
#  Politique d'accès et attributs
# -----------------------------------------------------------------------------
def attributs_politique(n: int) -> list:
    if not 1 <= n <= UNIVERS - 1:
        sys.exit(f"ERREUR : nombre de feuilles {n} hors limites (1 à {UNIVERS - 1})")
    return [str(i) for i in range(1, n + 1)]      # Waters11 : pk["h"][1..UNIVERS] (h[0] inutilisé)


def politique(n: int, porte: str = "and") -> str:
    """Politique de n feuilles : '1 and 2 and ... and n' (ou 'or').
    AND = pire cas pour le déchiffrement (toutes les feuilles sont utilisées)."""
    return f" {porte} ".join(attributs_politique(n))


def attributs_vehicule(n: int, profil: str) -> list:
    """autorise     : les n attributs de la politique ;
       non_autorise : n-1 attributs de la politique + 1 attribut hors politique
                      (même nombre d'attributs, mais la politique AND n'est PAS satisfaite)."""
    a = attributs_politique(n)
    return a if profil == "autorise" else a[:-1] + [str(ATTRIBUT_HORS_POLITIQUE)]


def libelle(attr: str) -> str:
    i = int(attr)
    return LIBELLES[i - 1] if 1 <= i <= len(LIBELLES) else f"ATTR_{i}"


# -----------------------------------------------------------------------------
#  Chemins
# -----------------------------------------------------------------------------
def fichier_cle_publique(algo, courbe):  return S.DONNEES / "cpabe" / algo / courbe / "cle_publique.bin"
def fichier_cle_maitre(algo, courbe):    return S.DONNEES / "oem" / "cpabe" / algo / courbe / "cle_maitre.bin"
def dossier_chiffre(algo, courbe, n):    return S.DONNEES / "cpabe" / algo / courbe / f"{n}feuilles"
def fichier_cek_sha(algo, courbe, n):    return S.DONNEES / "oem" / "cpabe" / algo / courbe / f"{n}feuilles.cek.sha256"


def fichier_cle_vehicule(algo, courbe, n, profil):
    return S.DONNEES / "vehicule" / "cpabe" / algo / courbe / f"{n}attributs_{profil}.cle"


def fichier_cek_recue(algo, courbe, n, profil):
    return S.DONNEES / "tcu" / "cpabe" / algo / courbe / f"{n}feuilles_{profil}.cek"


# -----------------------------------------------------------------------------
#  Sérialisation compacte (fichiers échangés) + taille « brute » des éléments
# -----------------------------------------------------------------------------
#  Format binaire simple, sans pickle (pas d'exécution de code au chargement) :
#     d = dict, l = liste, s = texte, i = entier, e = élément de groupe, p = politique
#  Chaque élément de groupe est stocké dans sa forme compressée PBC (G1 = 33 octets
#  sur BN254, G2 = 65, GT = 384, Zp = 32). La « taille brute » ne compte que ces
#  octets (ce qu'un format optimal transmettrait) ; la taille du fichier ajoute
#  la structure (noms des champs, longueurs) et la politique en texte.
def _ecrire(obj, group, out: list, compte: list):
    if isinstance(obj, dict):
        out.append(b"d" + struct.pack(">H", len(obj)))
        for k in sorted(obj, key=str):
            _ecrire(str(k), group, out, compte)
            _ecrire(obj[k], group, out, compte)
    elif isinstance(obj, (list, tuple)):
        out.append(b"l" + struct.pack(">H", len(obj)))
        for x in obj:
            _ecrire(x, group, out, compte)
    elif isinstance(obj, str):
        b = obj.encode(); out.append(b"s" + struct.pack(">H", len(b)) + b)
    elif isinstance(obj, int):
        b = str(obj).encode(); out.append(b"i" + struct.pack(">H", len(b)) + b)
    elif type(obj).__name__ == "BinNode":                    # arbre de politique de Charm
        b = str(obj).encode(); out.append(b"p" + struct.pack(">H", len(b)) + b)
    else:                                                    # élément de groupe (G1, G2, GT, Zp)
        s = group.serialize(obj)                             # b"<type>:<base64>"
        t, b64 = s.split(b":", 1)
        brut = base64.b64decode(b64)
        compte[0] += len(brut)
        out.append(b"e" + t + struct.pack(">I", len(brut)) + brut)


def serialiser(obj, group):
    """-> (octets du fichier, taille brute des éléments de groupe en octets)."""
    out, compte = [], [0]
    _ecrire(obj, group, out, compte)
    return b"".join(out), compte[0]


def deserialiser(data: bytes, group, util=None):
    """Inverse de serialiser. util (MSP de Charm) reconstruit l'arbre de politique."""
    pos = 0

    def lire():
        nonlocal pos
        tag = data[pos:pos + 1]; pos += 1
        if tag in (b"d", b"l"):
            n = struct.unpack(">H", data[pos:pos + 2])[0]; pos += 2
            if tag == b"d":
                return {lire(): lire() for _ in range(n)}
            return [lire() for _ in range(n)]
        if tag in (b"s", b"i", b"p"):
            n = struct.unpack(">H", data[pos:pos + 2])[0]; pos += 2
            v = data[pos:pos + n].decode(); pos += n
            if tag == b"i":
                return int(v)
            if tag == b"p":
                return util.createPolicy(v)
            return v
        if tag == b"e":
            t = data[pos:pos + 1]; pos += 1
            n = struct.unpack(">I", data[pos:pos + 4])[0]; pos += 4
            brut = data[pos:pos + n]; pos += n
            return group.deserialize(t + b":" + base64.b64encode(brut))
        raise ValueError(f"fichier CP-ABE corrompu (octet {pos - 1})")

    obj = lire()
    if pos != len(data):
        raise ValueError("fichier CP-ABE corrompu (octets en trop)")
    return obj


# -----------------------------------------------------------------------------
#  Enveloppe : k = SHA-256(R), CEK chiffrée par AES-256-GCM
# -----------------------------------------------------------------------------
def cle_depuis_gt(R, group) -> bytes:
    return hashlib.sha256(b"OTA-CPABE-KDF|" + group.serialize(R)).digest()


def associe(algo: str, courbe: str, pol: str) -> bytes:
    """Données associées de l'AES-GCM : lient la CEK enveloppée à l'algorithme et à la politique."""
    return f"{algo}|{courbe}|{pol}".encode()


def memoire_max_mo() -> float:
    """Pic de mémoire résidente du programme (Mo) ; None si indisponible (Windows)."""
    try:
        import resource
        r = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return round(r / 1024 / (1024 if sys.platform == "darwin" else 1), 2)
    except Exception:
        return None
