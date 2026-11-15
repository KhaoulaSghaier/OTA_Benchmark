#!/usr/bin/env python3
# =============================================================================
#  CP-ABE KEYGEN — BSW07 — Bethencourt, Sahai, Waters, IEEE S&P 2007   (Autorité)
# =============================================================================
#
#  Prérequis : Charm-Crypto (voir LISEZMOI_CPABE.md / installer_cpabe_linux.sh)
#  Lancer    : python generation_cle.py --courbe BN254 --attributs 10   (clés autorise + non_autorise)
#
#  BSW07 en bref :
#     - schéma historique du CP-ABE (celui du toolkit « cpabe » de La Manna et al. 2021) ;
#     - version « asymétrique » de Charm (S. Agrawal) : politique AND / OR convertie en MSP,
#     - couplages de type III ; l'original (symétrique, SS512) est charm abenc_bsw07 ;
#     - clé secrète : 2n+1 éléments (n attributs) ; chiffré : 2n+1 éléments + 1 GT (n feuilles) ;
#     - Decrypt : 2n+1 couplages (n feuilles utilisées) -> le plus lent quand n grandit.
#  Le code commun du programme est dans OEM/CPABE/etapes_cpabe_oem.py,
#  l'algorithme lui-même vient de Charm (bsw07), voir cpabe_commun.py.
# =============================================================================

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))      # OEM/CPABE/etapes_cpabe_oem.py
from etapes_cpabe_oem import main_generation_cle                                          # noqa: E402

if __name__ == "__main__":
    main_generation_cle("bsw07")
