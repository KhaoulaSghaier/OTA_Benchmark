#!/usr/bin/env python3
# =============================================================================
#  CP-ABE KEYGEN — AC17 = FAME — Agrawal & Chase, ACM CCS 2017   (Autorité)
# =============================================================================
#
#  Prérequis : Charm-Crypto (voir LISEZMOI_CPABE.md / installer_cpabe_linux.sh)
#  Lancer    : python generation_cle.py --courbe BN254 --attributs 10   (clés autorise + non_autorise)
#
#  AC17 = FAME en bref :
#     - « FAME : Fast Attribute-based Message Encryption » : AC17 et FAME sont LE MÊME schéma ;
#     - univers d'attributs non borné, sécurité sous l'hypothèse d-Lin (ici d = 2, DLIN),
#     - couplages de type III ;
#     - clé secrète : 3n+6 éléments ; chiffré : 3n+3 éléments + 1 GT (plus gros que les autres) ;
#     - Decrypt : 6 couplages QUEL QUE SOIT n (2(d+1)) -> le plus rapide pour les grandes politiques.
#  Le code commun du programme est dans OEM/CPABE/etapes_cpabe_oem.py,
#  l'algorithme lui-même vient de Charm (ac17), voir cpabe_commun.py.
# =============================================================================

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))      # OEM/CPABE/etapes_cpabe_oem.py
from etapes_cpabe_oem import main_generation_cle                                          # noqa: E402

if __name__ == "__main__":
    main_generation_cle("ac17")
