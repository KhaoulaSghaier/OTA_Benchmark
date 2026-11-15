#!/usr/bin/env python3
# =============================================================================
#  CP-ABE DECRYPT (enveloppe de la CEK) — BSW07 — Bethencourt, Sahai, Waters, IEEE S&P 2007   (TCU / véhicule)
# =============================================================================
#
#  Prérequis : Charm-Crypto (voir LISEZMOI_CPABE.md / installer_cpabe_linux.sh)
#  Lancer    : python dechiffrement_cpabe.py --courbe BN254 --feuilles 10 [--profil non_autorise]
#
#  BSW07 en bref :
#     - schéma historique du CP-ABE (celui du toolkit « cpabe » de La Manna et al. 2021) ;
#     - version « asymétrique » de Charm (S. Agrawal) : politique AND / OR convertie en MSP,
#     - couplages de type III ; l'original (symétrique, SS512) est charm abenc_bsw07 ;
#     - clé secrète : 2n+1 éléments (n attributs) ; chiffré : 2n+1 éléments + 1 GT (n feuilles) ;
#     - Decrypt : 2n+1 couplages (n feuilles utilisées) -> le plus lent quand n grandit.
#  Le code commun du programme est dans TCU/CPABE/etapes_cpabe_tcu.py,
#  l'algorithme lui-même vient de Charm (bsw07), voir cpabe_commun.py.
# =============================================================================

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))      # TCU/CPABE/etapes_cpabe_tcu.py
from etapes_cpabe_tcu import main_dechiffrement                                          # noqa: E402

if __name__ == "__main__":
    main_dechiffrement("bsw07")
