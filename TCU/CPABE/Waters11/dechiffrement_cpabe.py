#!/usr/bin/env python3
# =============================================================================
#  CP-ABE DECRYPT (enveloppe de la CEK) — Waters11 — B. Waters, PKC 2011 (version « petit univers »)   (TCU / véhicule)
# =============================================================================
#
#  Prérequis : Charm-Crypto (voir LISEZMOI_CPABE.md / installer_cpabe_linux.sh)
#  Lancer    : python dechiffrement_cpabe.py --courbe BN254 --feuilles 10 [--profil non_autorise]
#
#  Waters11 en bref :
#     - politique convertie en matrice LSSS (programme monotone) ;
#     - univers d'attributs BORNÉ et fixé au Setup (ici 32 attributs numérotés 1..32) :
#     - la clé publique contient un élément de G1 par attribut de l'univers ;
#     - clé secrète : n+2 éléments ; chiffré : 2n+1 éléments + 1 GT ; Decrypt : n+2 couplages ;
#     - c'est l'algorithme retenu par Morales-Sandoval et al. 2020.
#  Le code commun du programme est dans TCU/CPABE/etapes_cpabe_tcu.py,
#  l'algorithme lui-même vient de Charm (waters11), voir cpabe_commun.py.
# =============================================================================

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))      # TCU/CPABE/etapes_cpabe_tcu.py
from etapes_cpabe_tcu import main_dechiffrement                                          # noqa: E402

if __name__ == "__main__":
    main_dechiffrement("waters11")
