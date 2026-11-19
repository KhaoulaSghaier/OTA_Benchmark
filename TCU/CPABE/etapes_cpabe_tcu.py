#!/usr/bin/env python3
# =============================================================================
#  ÉTAPE CP-ABE CÔTÉ TCU (véhicule) — déchiffrement de l'enveloppe de la CEK
# =============================================================================
#
#     python TCU/CPABE/<Algo>/dechiffrement_cpabe.py --courbe BN254 --feuilles 10
#     python TCU/CPABE/<Algo>/dechiffrement_cpabe.py --feuilles 10 --profil non_autorise
#
#  Le véhicule n'utilise que ce qu'il a reçu : la clé publique (diffusée / usine),
#  SA clé secrète (installée par l'autorité) et le chiffré CP-ABE + la CEK enveloppée.
#  Il n'importe rien de OEM/ et ne voit jamais la clé maître.
#
#  Decrypt : retrouve R si ses attributs satisfont la politique, puis k = SHA-256(R)
#            et la CEK (AES-256-GCM). Sinon : REFUSÉ (politique non satisfaite).
#  Le temps « dechiffrement » = CP-ABE seul ; « enveloppe » = CP-ABE + SHA-256 + AES-GCM.
# =============================================================================

import argparse
import contextlib
import hashlib
import io
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RACINE))

import stockage as S                                       # noqa: E402
import cpabe_commun as C                                   # noqa: E402

DOSSIERS = {"bsw07": "Bsw07", "waters11": "Waters11", "ac17": "Ac17", "fabeo": "Fabeo"}


def dechiffrer(algo: str, courbe: str, n: int, profil: str = "autorise", repeter: int = 1) -> dict:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    schema, group, _, util = C.charger(algo, courbe)
    dos = DOSSIERS[algo]
    d = C.dossier_chiffre(algo, courbe, n)
    fsk = C.fichier_cle_vehicule(algo, courbe, n, profil)
    S.exiger(C.fichier_cle_publique(algo, courbe), f"python OEM/CPABE/{dos}/setup.py --courbe {courbe}")
    S.exiger(fsk, f"python OEM/CPABE/{dos}/generation_cle.py --courbe {courbe} --attributs {n}")
    S.exiger(d / "chiffre_abe.bin", f"python OEM/CPABE/{dos}/chiffrement_cpabe.py --courbe {courbe} --feuilles {n}")

    pk = C.deserialiser(C.fichier_cle_publique(algo, courbe).read_bytes(), group)
    sk = C.deserialiser(fsk.read_bytes(), group)
    ct = C.deserialiser((d / "chiffre_abe.bin").read_bytes(), group, util)
    cek_env = (d / "cek_enveloppee.bin").read_bytes()
    pol = (d / "politique.txt").read_text(encoding="utf-8")

    def operation():
        with contextlib.redirect_stdout(io.StringIO()):    # Charm affiche « Policy not satisfied. »
            return schema.decrypt(pk, ct, sk)

    def enveloppe():
        R = operation()
        if R is None:
            return None
        aad = C.associe(algo, courbe, pol)
        return AESGCM(C.cle_depuis_gt(R, group)).decrypt(cek_env[:12], cek_env[12:], aad)

    R, t = S.chrono(operation, repeter)
    r = {"etape": "tcu_cpabe_dechiffrement", "algo": C.ALGOS[algo][0], "courbe": courbe,
         "n_feuilles": n, "profil": profil, "attributs_vehicule": " ".join(sk["attr_list"]),
         "politique": pol, "chiffre_abe_fichier_octets": (d / "chiffre_abe.bin").stat().st_size,
         "cle_secrete_fichier_octets": fsk.stat().st_size}
    if R is None:
        r["resultat"] = "REFUSÉ : les attributs du véhicule ne satisfont pas la politique"
    else:
        try:
            cek, t_tot = S.chrono(enveloppe, repeter)
        except InvalidTag:
            cek, t_tot = None, None
            r["resultat"] = "REFUSÉ : tag AES-GCM invalide (CEK enveloppée modifiée, ou fichiers venant de Setup différents)"
        if cek is not None:
            S.ecrire_octets(C.fichier_cek_recue(algo, courbe, n, profil), cek)
            r["enveloppe_ms_median"] = S.mediane(t_tot)
            r["cek_octets"] = len(cek)
            r["cek_sha256"] = hashlib.sha256(cek).hexdigest()
            r["resultat"] = "ACCEPTÉ : CEK retrouvée"
    m = S.mediane(t)
    r.update({"repetitions": len(t), "dechiffrement_ms_median": m, "dechiffrement_ms_min": min(t),
              "dechiffrement_ms_max": max(t), "debit_ops_par_s_median": 1e3 / m if m else None,
              "memoire_max_Mo": C.memoire_max_mo()})
    return r


def main_dechiffrement(algo: str):
    ap = argparse.ArgumentParser(description=f"TCU — déchiffrement CP-ABE de la CEK ({C.ALGOS[algo][0]})")
    ap.add_argument("--courbe", choices=C.COURBES, default=C.COURBE_DEFAUT)
    ap.add_argument("--feuilles", type=int, default=10, help="feuilles de la politique (1, 5, 10, 20, 30)")
    ap.add_argument("--profil", choices=C.PROFILS, default="autorise",
                    help="clé du véhicule : autorise (satisfait la politique) ou non_autorise "
                         "(il lui manque un attribut : refusé avec --porte and)")
    ap.add_argument("--repeter", type=int, default=1)
    a = ap.parse_args()
    print(f"TCU — déchiffrement {C.ALGOS[algo][0]} sur {a.courbe} : {a.feuilles} feuilles, véhicule {a.profil}")
    r = dechiffrer(algo, a.courbe, a.feuilles, a.profil, a.repeter)
    for k, v in r.items():
        print(f"  {k:<28}: {v:.3f}" if isinstance(v, float) else f"  {k:<28}: {v}")
    S.resultat(r)
