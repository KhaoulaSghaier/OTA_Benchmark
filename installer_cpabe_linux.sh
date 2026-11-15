#!/usr/bin/env bash
# =============================================================================
#  INSTALLATION DE CHARM-CRYPTO (CP-ABE) — Linux Debian/Ubuntu, WSL, Raspberry Pi OS
# =============================================================================
#
#     chmod +x installer_cpabe_linux.sh && ./installer_cpabe_linux.sh
#     python3 tester_cpabe.py --feuilles 1 5          # vérification
#
#  Étapes :
#     1. paquets système : compilateur, GMP, OpenSSL, flex/bison, autotools (+ autoconf-archive) ;
#     2. bibliothèque PBC (couplages) compilée depuis https://github.com/blynn/pbc
#        (pas de paquet libpbc-dev dans Ubuntu/Debian) et installée dans /usr/local/lib ;
#     3. pip install charm-crypto-framework (Charm 0.62) + cryptography psutil numpy matplotlib.
#  Variable : PYTHON=python3 (l'interpréteur utilisé ensuite par les campagnes).
#  Si pip refuse (« externally-managed-environment », Ubuntu 23.04+ / Debian 12+),
#  le script relance avec --break-system-packages (installation pour l'utilisateur).
# =============================================================================
set -Eeuo pipefail
PY="${PYTHON:-python3}"

echo "== 1/3 paquets système (sudo)"
sudo apt-get update
sudo apt-get install -y build-essential git m4 flex bison libgmp-dev libssl-dev \
     autoconf automake libtool autoconf-archive python3-dev python3-pip python3-venv util-linux

echo "== 2/3 bibliothèque PBC"
if ldconfig -p | grep -q "libpbc.so"; then
  echo "PBC déjà installée : $(ldconfig -p | grep libpbc.so | head -1)"
else
  TMP="$(mktemp -d)"
  git clone --depth 1 https://github.com/blynn/pbc "$TMP/pbc"
  ( cd "$TMP/pbc" && ./setup && ./configure && make -j"$(nproc)" && sudo make install )
  sudo ldconfig
  rm -rf "$TMP"
fi

echo "== 3/3 Charm-Crypto et dépendances Python"
PAQUETS="charm-crypto-framework cryptography psutil numpy matplotlib"
if "$PY" -c "import sys; sys.exit(sys.prefix == sys.base_prefix)"; then   # environnement virtuel
  "$PY" -m pip install $PAQUETS
else
  "$PY" -m pip install --user $PAQUETS || "$PY" -m pip install --user --break-system-packages $PAQUETS
fi

"$PY" - <<'EOF'
from charm.toolbox.pairinggroup import PairingGroup, GT
from charm.schemes.abenc.ac17 import AC17CPABE
g = PairingGroup("BN254"); s = AC17CPABE(g, 2); pk, msk = s.setup()
R = g.random(GT); sk = s.keygen(pk, msk, ["1", "2"])
assert s.decrypt(pk, s.encrypt(pk, R, "1 and 2"), sk) == R
print("[OK] Charm-Crypto fonctionne (AC17 / BN254)")
EOF
echo "Suite : python3 tester_cpabe.py   puis   cd resource_monitoring && ./lancer_campagnes_cpabe.sh"
