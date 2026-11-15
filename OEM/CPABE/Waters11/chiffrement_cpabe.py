#!/usr/bin/env python3
# =============================================================================
#  CP-ABE ENCRYPT (enveloppe de la CEK) — Waters11 — B. Waters, PKC 2011 (version « petit univers »)   (OEM)
# =============================================================================
#
#  Prérequis : Charm-Crypto (voir LISEZMOI_CPABE.md / installer_cpabe_linux.sh)
#  Lancer    : python chiffrement_cpabe.py --courbe BN254 --feuilles 10 [--repeter 20]
#
#  Waters11 en bref :
#     - politique convertie en matrice LSSS (programme monotone) ;
#     - univers d'attributs BORNÉ et fixé au Setup (ici 32 attributs numérotés 1..32) :
#     - la clé publique contient un élément de G1 par attribut de l'univers ;
#     - clé secrète : n+2 éléments ; chiffré : 2n+1 éléments + 1 GT ; Decrypt : n+2 couplages ;
#     - c'est l'algorithme retenu par Morales-Sandoval et al. 2020.
#  Le code commun du programme est dans OEM/CPABE/etapes_cpabe_oem.py,
#  l'algorithme lui-même vient de Charm (waters11), voir cpabe_commun.py.
# =============================================================================

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))      # OEM/CPABE/etapes_cpabe_oem.py
from etapes_cpabe_oem import main_chiffrement                                          # noqa: E402

if __name__ == "__main__":
    main_chiffrement("waters11")
