#!/usr/bin/env python3
# =============================================================================
#  PIPELINE OTA DE BOUT EN BOUT — chiffrement + digest + signature, OEM puis TCU
# =============================================================================
#
#  Lancer :  python pipeline_ota.py                                   (AES-128 + Merkle + ECDSA P-256)
#            python pipeline_ota.py --chiffrement chacha20 --digest flat --signature ed25519
#            python pipeline_ota.py --paquet 16 --chunk 16 --entrees 100
#
#  Ce script ne mesure pas de benchmark (c'est le rôle de resource_monitoring/) :
#  il MONTRE que les étapes s'enchaînent, dans l'ordre du protocole, en passant
#  par les FICHIERS de donnees/ comme le feraient deux machines différentes.
#
#    OEM (constructeur)                                         fichiers produits
#      1. chiffrement du paquet, chunk par chunk      -> donnees/oem/chiffres/  + CEK (canal_cle/)
#      2. digest sur les chunks CHIFFRÉS              -> donnees/oem/digest/    (racine + preuves)
#      3. manifeste (en-tête + racine + N entrées)    -> donnees/oem/manifestes/ (manifeste + signature)
#         signé avec la clé privée du constructeur
#    VÉHICULE (TCU)                                             fichiers lus
#      4. vérification de la signature (clé publique installée à l'usine) + anti-rejeu
#      5. vérification de chaque chunk avec la racine LUE DANS LE MANIFESTE VÉRIFIÉ
#      6. déchiffrement avec la CEK et l'en-tête du manifeste -> donnees/tcu/firmware/
#
#  Toutes les briques se combinent : 3 chiffrements x 3 digests x 2 signatures.
#  Puis des attaques sont rejouées pour montrer quelle brique arrête quoi.
# =============================================================================

import argparse
import json
import os
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parent
sys.path[:0] = [str(RACINE), str(RACINE / "OEM"), str(RACINE / "TCU")]

import stockage as S                                                  # noqa: E402
from config import (BRIQUES_CHIFFREMENT, BRIQUES_DIGEST, BRIQUES_SIGNATURE, NOMS_ALGO,  # noqa: E402
                    VERSION, oem_chiffrement, oem_signature, tcu_signature, classe_aead)
import etapes_oem as OEM                                              # noqa: E402
import etapes_tcu as TCU                                              # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--chiffrement", choices=sorted(BRIQUES_CHIFFREMENT), default="aes128")
ap.add_argument("--digest", choices=sorted(BRIQUES_DIGEST), default="merkle")
ap.add_argument("--signature", choices=sorted(BRIQUES_SIGNATURE), default="ecdsa_p256")
ap.add_argument("--paquet", type=int, default=4, help="taille du paquet en MB")
ap.add_argument("--chunk", type=int, default=64, help="taille de chunk en KB")
ap.add_argument("--entrees", type=int, default=10, help="nombre d'entrées du manifeste")
ap.add_argument("--sans-attaques", action="store_true")
a = ap.parse_args()
ch, dg, sg, p, c, n = a.chiffrement, a.digest, a.signature, a.paquet, a.chunk, a.entrees
INSTALLEE = VERSION - 1                      # le véhicule a la version précédente


def etape(titre):
    print(f"\n--- {titre} " + "-" * max(0, 72 - len(titre)))


print(f"Combinaison : {NOMS_ALGO[ch]} + {NOMS_ALGO[dg]} + {NOMS_ALGO[sg]} | "
      f"paquet {p} MB, chunks {c} KB, manifeste de {n} entrées")

# =============================================================================
#  CÔTÉ OEM
# =============================================================================
etape("OEM 1 — chiffrement")
r = OEM.chiffrer(ch, p, c)
print(f"{r['n_chunks']} chunks chiffrés en {r['chiffrement_ms_median']:.2f} ms -> {r['dossier']}")

etape("OEM 2 — digest sur les chunks chiffrés")
r = OEM.calculer_digest(dg, ch, p, c)
print(f"racine de {r['racine_octets']} octets en {r['construction_ms_median']:.2f} ms ; "
      f"preuves diffusées : {r['preuves_octets']} octets -> {r['dossier']}")

etape("OEM 3 — manifeste signé")
r = OEM.signer_manifeste(sg, n, VERSION, ch, dg, p, c)
print(f"manifeste de {r['manifeste_octets']} octets, signature de {r['signature_octets']} octets "
      f"en {r['signature_us_median']:.0f} µs -> {r['dossier']}")

# =============================================================================
#  CÔTÉ VÉHICULE (TCU) : ne lit que des fichiers
# =============================================================================
etape(f"TCU 4 — vérification de la signature (version installée : {INSTALLEE})")
r = TCU.verifier_signature(sg, n, INSTALLEE, ch, dg, p, c)
print(f"{r['resultat']} ({r['verification_us_median']:.0f} µs)")
if r["resultat"] != "ACCEPTÉ":
    sys.exit("Mise à jour rejetée.")
manifeste = r["manifeste"]
racine = bytes.fromhex(manifeste["digest"]["racine"])
n_attendu = manifeste["chiffrement"]["n_chunks"]

etape("TCU 5 — vérification de chaque chunk avec la racine du manifeste")
r = TCU.verifier_digest(dg, ch, p, c, racine=racine, n_chunks=n_attendu)
print(f"{r['resultat']} ({r.get('verification_ms_median', 0):.2f} ms)")
if r["resultat"] != "ACCEPTÉ":
    sys.exit("Mise à jour rejetée.")

etape("TCU 6 — déchiffrement")
r = TCU.dechiffrer(ch, p, c, entete=manifeste["chiffrement"])
print(f"{r['resultat']} ({r['dechiffrement_ms_median']:.2f} ms) ; firmware identique à l'original : "
      f"{r['identique_au_firmware']} -> {r['fichier']}")

if a.sans_attaques:
    sys.exit(0)

# =============================================================================
#  ATTAQUES (rejouées sur des copies en mémoire des fichiers reçus)
# =============================================================================
etape("Attaques")
dossier_m = S.dossier_manifeste(sg, S.nom_manifeste(n, ch, dg, p, c))
octets = (dossier_m / "manifeste.json").read_bytes()
sig = (dossier_m / "manifeste.sig").read_bytes()
VS = tcu_signature(sg)
pk = VS.charger_cle_publique(S.fichier_cle_publique(sg).read_bytes())
chunks = S.lire_chunks(S.dossier_chiffres(ch, p, c))
k = len(chunks) // 2


def sur_signature(nom, data, s, version=INSTALLEE):
    try:
        VS.verifier_manifeste(pk, data, s, version)
        res = "NON détectée !"
    except (VS.SignatureError, VS.RejeuError) as e:
        res = f"bloquée par la signature -> {e}"
    print(f"  {nom:<46} {res}")


def sur_chunks(nom, liste):
    res = TCU.verifier_digest(dg, ch, p, c, racine=racine, n_chunks=n_attendu, chunks=liste)["resultat"]
    print(f"  {nom:<46} {'bloquée par le digest -> ' + res if res != 'ACCEPTÉ' else 'NON détectée !'}")


faux = json.loads(octets); faux["digest"]["racine"] = os.urandom(32).hex()
sur_signature("racine du digest remplacée dans le manifeste", OEM.serialiser(faux), sig)
pirate_sk, _ = oem_signature(sg).generer_cles()
sur_signature("manifeste signé par un pirate", octets, oem_signature(sg).signer(pirate_sk, octets))
sur_signature("ancien manifeste rejoué (signature valide)", octets, sig, version=VERSION)

modif = list(chunks); b = bytearray(modif[k]); b[10] ^= 1; modif[k] = bytes(b)
sur_chunks("chunk modifié en route", modif)
CH = oem_chiffrement(ch)
h = S.dict_vers_entete(S.lire_json(S.dossier_chiffres(ch, p, c) / "entete.json"))
cek = S.fichier_cek(ch, p, c).read_bytes()
forge = list(chunks); forge[k] = CH.encrypt_chunk(classe_aead(CH)(cek), h, k, os.urandom(c * 1024))
tag_ok = TCU.dechiffrer(ch, p, c, chunks=forge)["resultat"] == "ACCEPTÉ"
sur_chunks(f"faux chunk à tag valide (CEK volée){' *' if tag_ok else ''}", forge)
if len(chunks) >= 2:
    sur_chunks("chunks permutés", [chunks[1], chunks[0]] + chunks[2:])
sur_chunks("chunk manquant", chunks[:-1])
if tag_ok:
    print("  * ce faux chunk passe le tag AEAD : seul le digest signé peut le bloquer.")
TCU.dechiffrer(ch, p, c)                     # remet le vrai firmware déchiffré sur le disque
