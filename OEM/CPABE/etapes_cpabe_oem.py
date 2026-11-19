#!/usr/bin/env python3
# =============================================================================
#  ÉTAPES CP-ABE CÔTÉ OEM / AUTORITÉ — programmes lancés séparément
# =============================================================================
#
#  Trois programmes par algorithme (BSW07, Waters11, AC17 = FAME, FABEO), chacun mesurable
#  seul par le moniteur de ressources (CPU, mémoire) :
#
#     python OEM/CPABE/<Algo>/setup.py              --courbe BN254
#     python OEM/CPABE/<Algo>/generation_cle.py     --courbe BN254 --attributs 10
#     python OEM/CPABE/<Algo>/chiffrement_cpabe.py  --courbe BN254 --feuilles 10
#
#  Setup        : (clé publique PK, clé maître MSK). MSK reste chez l'autorité.
#  KeyGen       : clé secrète d'un véhicule pour une liste d'attributs. On crée deux
#                 clés de même taille : « autorise » (satisfait la politique) et
#                 « non_autorise » (il lui manque un attribut) -> test de refus côté TCU.
#  Encrypt      : chiffre un R aléatoire de GT sous la politique de N feuilles ;
#                 la CEK est enveloppée par AES-256-GCM avec k = SHA-256(R).
#                 Avec --chiffrement/--paquet/--chunk : enveloppe la VRAIE CEK de la
#                 campagne (donnees/canal_cle/...), sinon une CEK aléatoire de 32 octets.
#
#  --repeter K refait l'opération mesurée K fois (les fichiers ne sont écrits qu'une
#  fois). Le débit est donné en opérations par seconde (= 1000 / temps médian en ms).
# =============================================================================

import argparse
import hashlib
import os
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RACINE))

import stockage as S                                       # noqa: E402
import cpabe_commun as C                                   # noqa: E402


def _commun(r: dict, t: list, nom: str) -> dict:
    m = S.mediane(t)
    r.update({"repetitions": len(t), f"{nom}_ms_median": m, f"{nom}_ms_min": min(t),
              f"{nom}_ms_max": max(t), "debit_ops_par_s_median": 1e3 / m if m else None,
              "memoire_max_Mo": C.memoire_max_mo()})
    return r


def _charger_pk_msk(algo, courbe, schema, group):
    fpk, fmsk = C.fichier_cle_publique(algo, courbe), C.fichier_cle_maitre(algo, courbe)
    S.exiger(fmsk, f"python OEM/CPABE/{DOSSIERS[algo]}/setup.py --courbe {courbe}")
    pk = C.deserialiser(fpk.read_bytes(), group)
    msk = C.deserialiser(fmsk.read_bytes(), group)
    return pk, msk


DOSSIERS = {"bsw07": "Bsw07", "waters11": "Waters11", "ac17": "Ac17", "fabeo": "Fabeo"}


# -----------------------------------------------------------------------------
#  SETUP (une fois, chez l'autorité)
# -----------------------------------------------------------------------------
def setup(algo: str, courbe: str, repeter: int = 1) -> dict:
    schema, group, _, _ = C.charger(algo, courbe)
    (pk, msk), t = S.chrono(schema.setup, repeter)
    pk_b, pk_brut = C.serialiser(pk, group)
    msk_b, msk_brut = C.serialiser(msk, group)
    S.ecrire_octets(C.fichier_cle_publique(algo, courbe), pk_b)
    S.ecrire_octets(C.fichier_cle_maitre(algo, courbe), msk_b)
    r = {"etape": "oem_cpabe_setup", "algo": C.ALGOS[algo][0], "courbe": courbe,
         "cle_publique_octets": pk_brut, "cle_publique_fichier_octets": len(pk_b),
         "cle_maitre_octets": msk_brut, "cle_maitre_fichier_octets": len(msk_b)}
    if algo == "waters11":
        r["univers_attributs"] = C.UNIVERS
    return _commun(r, t, "setup")


# -----------------------------------------------------------------------------
#  KEYGEN (une fois par véhicule)
# -----------------------------------------------------------------------------
def generer_cle(algo: str, courbe: str, n: int, repeter: int = 1) -> dict:
    schema, group, _, _ = C.charger(algo, courbe)
    pk, msk = _charger_pk_msk(algo, courbe, schema, group)
    tailles = {}
    t_mesure = None
    for profil in C.PROFILS:
        attrs = C.attributs_vehicule(n, profil)
        # seule la clé « autorise » est chronométrée (les deux ont le même nombre d'attributs)
        sk, t = S.chrono(lambda: schema.keygen(pk, msk, attrs), repeter if profil == "autorise" else 1)
        if profil == "autorise":
            t_mesure = t
        b, brut = C.serialiser(sk, group)
        S.ecrire_octets(C.fichier_cle_vehicule(algo, courbe, n, profil), b)
        tailles[profil] = (brut, len(b))
    r = {"etape": "oem_cpabe_keygen", "algo": C.ALGOS[algo][0], "courbe": courbe,
         "n_attributs": n, "attributs": " ".join(C.attributs_vehicule(n, "autorise")),
         "cle_secrete_octets": tailles["autorise"][0],
         "cle_secrete_fichier_octets": tailles["autorise"][1]}
    return _commun(r, t_mesure, "keygen")


# -----------------------------------------------------------------------------
#  ENCRYPT (à chaque campagne) : enveloppe CP-ABE de la CEK
# -----------------------------------------------------------------------------
def chiffrer(algo: str, courbe: str, n: int, porte: str = "and", repeter: int = 1,
             chiff=None, p=None, c=None) -> dict:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    schema, group, GT, _ = C.charger(algo, courbe)
    fpk = C.fichier_cle_publique(algo, courbe)
    S.exiger(fpk, f"python OEM/CPABE/{DOSSIERS[algo]}/setup.py --courbe {courbe}")
    pk = C.deserialiser(fpk.read_bytes(), group)
    pol = C.politique(n, porte)

    if chiff and p and c:                                  # vraie CEK d'une campagne
        f = S.fichier_cek(chiff, p, c)
        S.exiger(f, f"python OEM/Chiffrement/<Algo>/chiffrement.py --paquet {p} --chunk {c}")
        cek, source = f.read_bytes(), str(f)
    else:
        cek, source = os.urandom(32), "aléatoire (32 octets)"

    def operation():
        R = group.random(GT)
        ct = schema.encrypt(pk, R, pol)
        return R, ct

    def enveloppe():
        R, ct = operation()
        nonce = os.urandom(12)
        aad = C.associe(algo, courbe, pol)
        return ct, nonce + AESGCM(C.cle_depuis_gt(R, group)).encrypt(nonce, cek, aad)

    _, t = S.chrono(operation, repeter)                    # CP-ABE seul (comparaison des schémas)
    (ct, cek_env), t_tot = S.chrono(enveloppe, repeter)    # CP-ABE + SHA-256 + AES-GCM

    d = C.dossier_chiffre(algo, courbe, n)
    ct_b, ct_brut = C.serialiser(ct, group)
    S.ecrire_octets(d / "chiffre_abe.bin", ct_b)
    S.ecrire_octets(d / "cek_enveloppee.bin", cek_env)
    (d / "politique.txt").write_text(pol, encoding="utf-8")
    S.ecrire_octets(C.fichier_cek_sha(algo, courbe, n), hashlib.sha256(cek).hexdigest().encode())
    if chiff and p and c:
        S.ecrire_json(d / "campagne.json", {"chiffrement": chiff, "paquet_MB": p, "chunk_KB": c})

    r = {"etape": "oem_cpabe_chiffrement", "algo": C.ALGOS[algo][0], "courbe": courbe,
         "n_feuilles": n, "porte": porte, "politique": pol, "cek": source,
         "chiffre_abe_octets": ct_brut, "chiffre_abe_fichier_octets": len(ct_b),
         "cek_enveloppee_octets": len(cek_env),
         "surcout_total_octets": len(ct_b) + len(cek_env),
         "enveloppe_ms_median": S.mediane(t_tot)}
    return _commun(r, t, "chiffrement")


# -----------------------------------------------------------------------------
#  Programmes (lignes de commande)
# -----------------------------------------------------------------------------
def _afficher(r: dict):
    for k, v in r.items():
        print(f"  {k:<28}: {v:.3f}" if isinstance(v, float) else f"  {k:<28}: {v}")
    S.resultat(r)


def _parser(desc: str):
    ap = argparse.ArgumentParser(description=desc)
    ap.add_argument("--courbe", choices=C.COURBES, default=C.COURBE_DEFAUT,
                    help=f"groupe de couplage (défaut {C.COURBE_DEFAUT})")
    ap.add_argument("--repeter", type=int, default=1, help="nombre d'opérations mesurées")
    return ap


def main_setup(algo: str):
    a = _parser(f"Autorité — Setup {C.ALGOS[algo][0]}").parse_args()
    print(f"Autorité — Setup {C.ALGOS[algo][0]} sur {a.courbe}")
    _afficher(setup(algo, a.courbe, a.repeter))


def main_generation_cle(algo: str):
    ap = _parser(f"Autorité — KeyGen {C.ALGOS[algo][0]}")
    ap.add_argument("--attributs", type=int, default=10,
                    help="nombre d'attributs du véhicule (= feuilles de la politique : 1, 5, 10, 20, 30)")
    a = ap.parse_args()
    print(f"Autorité — KeyGen {C.ALGOS[algo][0]} sur {a.courbe} : {a.attributs} attributs")
    _afficher(generer_cle(algo, a.courbe, a.attributs, a.repeter))


def main_chiffrement(algo: str):
    ap = _parser(f"OEM — chiffrement CP-ABE de la CEK ({C.ALGOS[algo][0]})")
    ap.add_argument("--feuilles", type=int, default=10, help="feuilles de la politique (1, 5, 10, 20, 30)")
    ap.add_argument("--porte", choices=["and", "or"], default="and",
                    help="and = pire cas au déchiffrement (défaut), or = n'importe quel attribut")
    ap.add_argument("--chiffrement", choices=["aes128", "aes256", "chacha20"],
                    help="avec --paquet et --chunk : enveloppe la CEK de cette campagne")
    ap.add_argument("--paquet", type=int)
    ap.add_argument("--chunk", type=int)
    a = ap.parse_args()
    print(f"OEM — chiffrement {C.ALGOS[algo][0]} sur {a.courbe} : politique de {a.feuilles} feuilles ({a.porte})")
    _afficher(chiffrer(algo, a.courbe, a.feuilles, a.porte, a.repeter, a.chiffrement, a.paquet, a.chunk))
