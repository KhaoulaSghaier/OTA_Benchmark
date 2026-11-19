# Brique CP-ABE : BSW07, Waters11, AC17 (= FAME) et FABEO

CP-ABE sert à **cibler les véhicules**. Il ne chiffre pas le firmware, seulement la clé CEK
(enveloppe numérique, comme dans La Manna et al. 2021) :

```
OEM  : R aléatoire dans GT  --CP-ABE.Encrypt(PK, R, politique)-->  chiffre_abe.bin
       k = SHA-256(R)       --AES-256-GCM(k, CEK)------------------>  cek_enveloppee.bin
TCU  : CP-ABE.Decrypt(PK, chiffre, SK_véhicule) -> R -> k -> CEK   (refus si la politique n'est pas satisfaite)
```

| Algorithme | Dossiers | Remarque |
|---|---|---|
| BSW07 (Bethencourt-Sahai-Waters 2007) | `OEM/CPABE/Bsw07/`, `TCU/CPABE/Bsw07/` | schéma historique, celui du toolkit de La Manna 2021 |
| Waters11 (Waters 2011, LSSS) | `OEM/CPABE/Waters11/`, `TCU/CPABE/Waters11/` | univers d'attributs borné (32 attributs numérotés 1..32) |
| AC17 = FAME (Agrawal-Chase, CCS 2017) | `OEM/CPABE/Ac17/`, `TCU/CPABE/Ac17/` | **AC17 et FAME sont le même schéma** (pas un 4e algorithme) |
| FABEO (Riepel-Wee, CCS 2022) | `OEM/CPABE/Fabeo/`, `TCU/CPABE/Fabeo/` | le plus récent ; code des auteurs dans `cpabe_fabeo.py` |

Les implémentations de BSW07, Waters11 et AC17 viennent de **Charm-Crypto 0.62** (versions « asymétriques »
écrites par S. Agrawal, l'auteur de FAME). FABEO vient du dépôt des auteurs
(https://github.com/DoreenRiepel/FABEO, licence MIT), repris tel quel dans `cpabe_fabeo.py`. Chaque opération est un **programme séparé**, que le moniteur de David peut mesurer seul :

| Opération | Programme | Qui |
|---|---|---|
| Setup | `OEM/CPABE/<Algo>/setup.py --courbe BN254` | autorité (PK diffusée, clé maître secrète) |
| Key generation | `OEM/CPABE/<Algo>/generation_cle.py --attributs N` | autorité, une fois par véhicule |
| Encryption | `OEM/CPABE/<Algo>/chiffrement_cpabe.py --feuilles N` | OEM, à chaque campagne |
| Decryption | `TCU/CPABE/<Algo>/dechiffrement_cpabe.py --feuilles N [--profil non_autorise]` | véhicule |

Fichiers ajoutés à la racine : `cpabe_commun.py` (sérialisation, politique, chemins, sans secret), `cpabe_fabeo.py` (schéma FABEO),
`tester_cpabe.py`, `installer_cpabe_linux.sh`, et `resource_monitoring/lancer_campagnes_cpabe.sh`.
**Aucun fichier existant n'est modifié.**

## 1. Installation (Linux, WSL, Raspberry Pi OS) — une fois

```bash
chmod +x installer_cpabe_linux.sh && ./installer_cpabe_linux.sh
```

Le script installe GMP, OpenSSL, les autotools (**avec `autoconf-archive`**, sinon `./setup` de PBC échoue),
compile **PBC depuis GitHub** (`github.com/blynn/pbc` : il n'existe pas de paquet `libpbc-dev`),
puis `pip install charm-crypto-framework`. Windows natif n'est pas supporté par Charm : utiliser WSL.

## 2. Vérifier que tout marche

```bash
python3 tester_cpabe.py                         # BN254, 4 algorithmes, feuilles 1 5 10 20 30 (~40 s)
python3 tester_cpabe.py --courbes SS512 BN254 MNT224
```

Pour chaque algorithme et chaque nombre de feuilles : véhicule autorisé -> CEK identique ;
véhicule non autorisé (il lui manque un attribut) -> refusé ; CEK enveloppée modifiée -> refusée ;
enveloppe d'une vraie CEK de campagne (`donnees/canal_cle/`) -> retrouvée. Le test travaille dans un dossier
temporaire et ne touche pas `donnees/`.

## 3. Lancer une opération à la main

```bash
python3 OEM/CPABE/Ac17/setup.py --courbe BN254
python3 OEM/CPABE/Ac17/generation_cle.py --courbe BN254 --attributs 10
python3 OEM/CPABE/Ac17/chiffrement_cpabe.py --courbe BN254 --feuilles 10
python3 TCU/CPABE/Ac17/dechiffrement_cpabe.py --courbe BN254 --feuilles 10
python3 TCU/CPABE/Ac17/dechiffrement_cpabe.py --courbe BN254 --feuilles 10 --profil non_autorise   # REFUSÉ
# envelopper la VRAIE CEK d'une campagne déjà chiffrée :
python3 OEM/CPABE/Ac17/chiffrement_cpabe.py --feuilles 10 --chiffrement aes128 --paquet 4 --chunk 64
```

Politique de N feuilles : `1 and 2 and ... and N` (`--porte or` possible). AND est le pire cas au
déchiffrement : toutes les feuilles servent. La clé du véhicule a N attributs.

## 4. Campagnes de mesure (moniteur de ressources)

```bash
cd resource_monitoring
chmod +x run_experiments.sh lancer_campagnes_cpabe.sh
QUICK=1 REPETITIONS=1 ./lancer_campagnes_cpabe.sh     # essai rapide (5 feuilles)
./lancer_campagnes_cpabe.sh                           # 4 algos x feuilles 1 5 10 20 30, BN254
ALGOS_CPABE="fabeo" COURBES="BN254 SS512" ./lancer_campagnes_cpabe.sh   # FABEO seul
COURBES="SS512 BN254" ./lancer_campagnes_cpabe.sh     # comparer aussi la courbe de La Manna 2021
python3 resumer_resultats.py                          # un CSV avec toutes les mesures
```

| Mesure du diagramme | Où |
|---|---|
| Setup, Key generation, Encryption, Decryption | une campagne par opération : `resultats/oem_cpabe_setup/`, `oem_cpabe_keygen/`, `oem_cpabe_chiffrement/`, `tcu_cpabe_dechiffrement/` |
| CPU time, memory | moniteur : `resultats/<campagne>/data/reduced_means.csv` (+ `memoire_max_Mo` dans RESULTAT) |
| Throughput | `debit_ops_par_s_median` (opérations / s = 1000 / temps médian) |
| Ciphertext / public key / secret key size | `chiffre_abe_octets`, `cle_publique_octets`, `cle_secrete_octets` |

Les tailles `*_octets` comptent les éléments de groupe compressés (ce qu'un format optimal transmet) ;
`*_fichier_octets` est la taille réelle du fichier (structure + politique en texte en plus).
`REPETER_CPABE=20` opérations par exécution, pour que le moniteur (0,1 s) ait assez d'échantillons.

## 5. Tailles théoriques (n = nombre d'attributs / de feuilles), vérifiées sur les fichiers

| | Clé publique | Clé secrète | Chiffré | Couplages au Decrypt |
|---|---|---|---|---|
| BSW07 | 5 éléments | 2n + 1 | 2n + 1 + 1 GT | 2n + 1 |
| Waters11 | 34 + 2 (dépend de l'univers, pas de n) | n + 2 | 2n + 1 + 1 GT | n + 2 |
| AC17 / FAME (d = 2) | 5 éléments | 3n + 6 | 3n + 3 + 1 GT | **6, constant** |
| FABEO | 3 éléments | n + 2 | n + 2 + 1 GT | **3, constant** |

## 6. Limites à dire honnêtement

- Charm est en Python au-dessus de PBC : les temps sont plus lents qu'en C, mais la **comparaison** entre
  schémas reste valable (même bibliothèque, mêmes courbes, même machine).
- PBC implémente BN254 (type F) de façon peu optimisée : un couplage y coûte beaucoup plus que sur SS512.
  Ce n'est pas une propriété des schémas ; à signaler si les temps BN254 paraissent élevés.
- SS512 ≈ 80 bits de sécurité (celle de La Manna 2021, insuffisante aujourd'hui) ;
  BN254 ≈ 100 bits après les attaques exTNFS (128 bits annoncés à l'origine) ; MNT224 du même ordre.
- FABEO est prouvé dans le modèle du groupe générique (+ oracle aléatoire), AC17 sous l'hypothèse standard DLIN.
- Pas encore fait : révocation des clés, intégration dans `pipeline_ota.py`
  (la CEK de `donnees/canal_cle/` reste stockée en clair, solution provisoire en attendant CP-ABE).

## 7. Git

```bash
git add cpabe_commun.py cpabe_fabeo.py tester_cpabe.py installer_cpabe_linux.sh LISEZMOI_CPABE.md \
        OEM/CPABE TCU/CPABE resource_monitoring/lancer_campagnes_cpabe.sh
git status          # vérifier : ni donnees/, ni resultats/, ni *.zip
```
