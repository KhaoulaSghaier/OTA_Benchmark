#!/usr/bin/env python3
# =============================================================================
#  CP-ABE KEYGEN — FABEO — Riepel & Wee, ACM CCS 2022   (Autorité)
# =============================================================================
#
#  Prérequis : Charm-Crypto (voir LISEZMOI_CPABE.md / installer_cpabe_linux.sh)
#  Lancer    : python generation_cle.py --courbe BN254 --attributs 10   (clés autorise + non_autorise)
#
#  FABEO en bref :
#     - « FABEO : Fast Attribute-Based Encryption with Optimal Security », le plus récent ;
#     - code des auteurs (github.com/DoreenRiepel/FABEO), voir cpabe_fabeo.py ;
#     - univers d'attributs illimité, couplages de type III, sécurité adaptative (groupe générique) ;
#     - clé secrète : n+2 éléments ; chiffré : n+2 éléments + 1 GT (le plus compact) ;
#     - Decrypt : 3 couplages QUEL QUE SOIT n -> le plus rapide au déchiffrement.
#  Le code commun du programme est dans OEM/CPABE/etapes_cpabe_oem.py,
#  l'algorithme lui-même est dans cpabe_fabeo.py (code des auteurs), voir cpabe_commun.py.
# =============================================================================

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))      # OEM/CPABE/etapes_cpabe_oem.py
from etapes_cpabe_oem import main_generation_cle                                          # noqa: E402

if __name__ == "__main__":
    main_generation_cle("fabeo")
