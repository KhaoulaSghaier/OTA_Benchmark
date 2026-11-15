#!/usr/bin/env python3
# =============================================================================
#  CP-ABE DECRYPT (enveloppe de la CEK) — AC17 = FAME — Agrawal & Chase, ACM CCS 2017   (TCU / véhicule)
# =============================================================================
#
#  Prérequis : Charm-Crypto (voir LISEZMOI_CPABE.md / installer_cpabe_linux.sh)
#  Lancer    : python dechiffrement_cpabe.py --courbe BN254 --feuilles 10 [--profil non_autorise]
#
#  AC17 = FAME en bref :
#     - « FAME : Fast Attribute-based Message Encryption » : AC17 et FAME sont LE MÊME schéma ;
#     - univers d'attributs non borné, sécurité sous l'hypothèse d-Lin (ici d = 2, DLIN),
#     - couplages de type III ;
#     - clé secrète : 3n+6 éléments ; chiffré : 3n+3 éléments + 1 GT (plus gros que les autres) ;
#     - Decrypt : 6 couplages QUEL QUE SOIT n (2(d+1)) -> le plus rapide pour les grandes politiques.
#  Le code commun du programme est dans TCU/CPABE/etapes_cpabe_tcu.py,
#  l'algorithme lui-même vient de Charm (ac17), voir cpabe_commun.py.
# =============================================================================

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))      # TCU/CPABE/etapes_cpabe_tcu.py
from etapes_cpabe_tcu import main_dechiffrement                                          # noqa: E402

if __name__ == "__main__":
    main_dechiffrement("ac17")
