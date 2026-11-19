#!/usr/bin/env python3
# =============================================================================
#  CP-ABE DECRYPT (enveloppe de la CEK) — FABEO — Riepel & Wee, ACM CCS 2022   (TCU / véhicule)
# =============================================================================
#
#  Prérequis : Charm-Crypto (voir LISEZMOI_CPABE.md / installer_cpabe_linux.sh)
#  Lancer    : python dechiffrement_cpabe.py --courbe BN254 --feuilles 10 [--profil non_autorise]
#
#  FABEO en bref :
#     - « FABEO : Fast Attribute-Based Encryption with Optimal Security », le plus récent ;
#     - code des auteurs (github.com/DoreenRiepel/FABEO), voir cpabe_fabeo.py ;
#     - univers d'attributs illimité, couplages de type III, sécurité adaptative (groupe générique) ;
#     - clé secrète : n+2 éléments ; chiffré : n+2 éléments + 1 GT (le plus compact) ;
#     - Decrypt : 3 couplages QUEL QUE SOIT n -> le plus rapide au déchiffrement.
#  Le code commun du programme est dans TCU/CPABE/etapes_cpabe_tcu.py,
#  l'algorithme lui-même est dans cpabe_fabeo.py (code des auteurs), voir cpabe_commun.py.
# =============================================================================

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))      # TCU/CPABE/etapes_cpabe_tcu.py
from etapes_cpabe_tcu import main_dechiffrement                                          # noqa: E402

if __name__ == "__main__":
    main_dechiffrement("fabeo")
