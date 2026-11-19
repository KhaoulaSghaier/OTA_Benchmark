#!/usr/bin/env python3
# =============================================================================
#  TEST DE LA BRIQUE CP-ABE (BSW07, Waters11, AC17 = FAME, FABEO)
# =============================================================================
#
#     python3 tester_cpabe.py                       # BN254, feuilles 1 5 10 20 30
#     python3 tester_cpabe.py --courbes SS512 BN254 --feuilles 1 5
#
#  Pour chaque algorithme, courbe et nombre de feuilles, vérifie que :
#     1. un véhicule AUTORISÉ retrouve exactement la CEK chiffrée par l'OEM ;
#     2. un véhicule NON AUTORISÉ (il lui manque un attribut) est REFUSÉ ;
#     3. une CEK enveloppée modifiée pendant la diffusion est REFUSÉE (tag AES-GCM) ;
#     4. l'enveloppe d'une VRAIE CEK de campagne (canal_cle/) fonctionne.
#  Travaille dans un dossier temporaire : donnees/ n'est pas modifié.
#  Affiche aussi un premier tableau de temps (1 mesure, sans le moniteur).
# =============================================================================

import argparse
import contextlib
import hashlib
import io
import os
import sys
import tempfile
from pathlib import Path

ap = argparse.ArgumentParser(description="Test de la brique CP-ABE")
ap.add_argument("--courbes", nargs="+", default=["BN254"])
ap.add_argument("--feuilles", nargs="+", type=int, default=[1, 5, 10, 20, 30])
ap.add_argument("--algos", nargs="+", default=["bsw07", "waters11", "ac17", "fabeo"])
a = ap.parse_args()

TMP = tempfile.mkdtemp(prefix="ota_cpabe_test_")
os.environ["OTA_DONNEES"] = TMP                       # AVANT d'importer stockage
RACINE = Path(__file__).resolve().parent
for p in (RACINE, RACINE / "OEM" / "CPABE", RACINE / "TCU" / "CPABE"):
    sys.path.insert(0, str(p))

import stockage as S                                   # noqa: E402
import cpabe_commun as C                               # noqa: E402
import etapes_cpabe_oem as OEM                         # noqa: E402
import etapes_cpabe_tcu as TCU                         # noqa: E402

C.charger("bsw07", "SS512")                            # message clair si Charm manque

echecs, lignes = [], []


def verifier(cond: bool, msg: str):
    print(("  [OK]    " if cond else "  [ÉCHEC] ") + msg)
    if not cond:
        echecs.append(msg)


def silencieux(f, *x, **k):
    with contextlib.redirect_stdout(io.StringIO()):
        return f(*x, **k)


for courbe in a.courbes:
    for algo in a.algos:
        print(f"\n=== {C.ALGOS[algo][0]} — {courbe}")
        rs = silencieux(OEM.setup, algo, courbe)
        for n in a.feuilles:
            rk = silencieux(OEM.generer_cle, algo, courbe, n)
            re_ = silencieux(OEM.chiffrer, algo, courbe, n)
            rd = silencieux(TCU.dechiffrer, algo, courbe, n, "autorise")
            sha_oem = C.fichier_cek_sha(algo, courbe, n).read_text()
            verifier(rd.get("cek_sha256") == sha_oem, f"{n:>2} feuilles : véhicule autorisé -> CEK identique")
            rn = silencieux(TCU.dechiffrer, algo, courbe, n, "non_autorise")
            verifier(rn["resultat"].startswith("REFUSÉ"), f"{n:>2} feuilles : véhicule non autorisé -> refusé")
            f = C.dossier_chiffre(algo, courbe, n) / "cek_enveloppee.bin"
            b = bytearray(f.read_bytes()); b[20] ^= 1; f.write_bytes(bytes(b))
            rt = silencieux(TCU.dechiffrer, algo, courbe, n, "autorise")
            verifier("tag AES-GCM" in rt["resultat"], f"{n:>2} feuilles : CEK enveloppée modifiée -> refusée")
            lignes.append((algo, courbe, n, rs["setup_ms_median"], rk["keygen_ms_median"],
                           re_["chiffrement_ms_median"], rd["dechiffrement_ms_median"],
                           rs["cle_publique_octets"], rk["cle_secrete_octets"], re_["chiffre_abe_octets"]))
        # 4. vraie CEK de campagne (fichier canal_cle/ créé ici comme le ferait le chiffrement)
        cek = os.urandom(16)
        S.ecrire_octets(S.fichier_cek("aes128", 4, 64), cek)
        silencieux(OEM.chiffrer, algo, courbe, 5, chiff="aes128", p=4, c=64)
        silencieux(OEM.generer_cle, algo, courbe, 5)
        rd = silencieux(TCU.dechiffrer, algo, courbe, 5, "autorise")
        verifier(rd.get("cek_sha256") == hashlib.sha256(cek).hexdigest(),
                 " 5 feuilles : CEK réelle de la campagne aes128 4MB_64KB retrouvée")

print("\nTemps (une mesure, ms) et tailles (octets, éléments compressés) :")
print(f"{'algo':<9}{'courbe':<8}{'N':>3}{'Setup':>9}{'KeyGen':>9}{'Encrypt':>9}{'Decrypt':>9}"
      f"{'|PK|':>7}{'|SK|':>7}{'|CT|':>7}")
for l in lignes:
    print(f"{l[0]:<9}{l[1]:<8}{l[2]:>3}{l[3]:>9.1f}{l[4]:>9.1f}{l[5]:>9.1f}{l[6]:>9.1f}{l[7]:>7}{l[8]:>7}{l[9]:>7}")
print(f"\n(dossier de test : {TMP})")
if echecs:
    sys.exit(f"\n{len(echecs)} ÉCHEC(S)")
print("\nTOUS LES TESTS CP-ABE SONT PASSÉS")
