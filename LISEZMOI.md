# OTA_Benchmark — benchmark crypto des mises à jour OTA

Chaque étape du protocole est un **programme séparé**, côté **OEM** (constructeur) ou côté **TCU** (véhicule).
Les programmes ne se parlent pas en mémoire : ils s'échangent des **fichiers** rangés dans `donnees/`
(voir `stockage.py`). Les mesures de ressources sont faites par le moniteur de David
(`resource_monitoring/run_experiments.sh`), lancé sur chaque programme séparément.

## Organisation

| Brique | OEM (produit) | TCU (consomme) |
|---|---|---|
| Chiffrement | `OEM/Chiffrement/<Aes128\|Aes256\|Chacha20Poly1305>/chiffrement.py` → dossier des chiffrés + CEK | `TCU/Dechiffrement/<Algo>/dechiffrement.py` |
| Digest | `OEM/Hash/<MerkleTree\|ChaineHash\|FlatHashList>/construction_*.py` → racine + preuves | `TCU/Verification_hash/<Digest>/verification_*.py` |
| Signature | `OEM/Signature/<EcdsaP256\|Ed25519\|Rsa3072>/signature.py` → manifeste signé | `TCU/Verification_signature/<Algo>/verification_signature.py` |

- `config.py` : paramètres du document (paquets, chunks, nombre d'entrées) et registre des briques.
- `stockage.py` : emplacement des fichiers échangés (seule dépendance commune OEM / TCU).
- `OEM/etapes_oem.py`, `TCU/etapes_tcu.py` : partie « programme » commune à chaque côté.
- `OEM/Signature/manifeste.py` : format unique du manifeste, pour tous les algorithmes de signature.

`donnees/` (créé à l'exécution, ignoré par Git) :

```
donnees/oem/chiffres/<chiffrement>/<P>MB_<C>KB/   entete.json + chunks/chunk_000000.bin ...
donnees/oem/digest/<digest>/<chiffrement>/<P>MB_<C>KB/   digest.json + preuves.bin
donnees/oem/manifestes/<signature>/<nom>/   manifeste.json + manifeste.sig
donnees/oem/cles/   clé privée de l'OEM          donnees/vehicule/cles/   clé publique (usine)
donnees/canal_cle/   CEK (simule CP-ABE)         donnees/tcu/firmware/    firmware déchiffré
```

## Lancer une étape

```bash
python OEM/Chiffrement/Aes128/chiffrement.py --paquet 4 --chunk 64
python TCU/Dechiffrement/Aes128/dechiffrement.py --paquet 4 --chunk 64
python OEM/Hash/MerkleTree/construction_merkle.py --chiffrement aes128 --paquet 4 --chunk 64
python TCU/Verification_hash/MerkleTree/verification_merkle.py --chiffrement aes128 --paquet 4 --chunk 64
python OEM/Signature/EcdsaP256/signature.py --entrees 50
python TCU/Verification_signature/EcdsaP256/verification_signature.py --entrees 50
```

Une étape TCU qui ne trouve pas son fichier d'entrée indique la commande OEM à lancer avant.
`--repeter K` refait l'opération K fois dans le même programme (opérations très courtes).
La dernière ligne affichée (`RESULTAT {...}`) contient les mesures de la brique en JSON.

## Pipeline OTA complet (démonstration + attaques)

```bash
python pipeline_ota.py --chiffrement chacha20 --digest flat --signature ed25519 --paquet 4 --chunk 64 --entrees 10
```

## Vecteurs de test officiels

```bash
python verifier_vecteurs.py      # GCM, RFC 8439, RFC 6979, RFC 8032
```

## Campagnes de mesure (Linux, WSL ou Raspberry Pi)

```bash
cd resource_monitoring
chmod +x run_experiments.sh lancer_campagnes.sh
QUICK=1 REPETITIONS=1 ./lancer_campagnes.sh     # essai rapide
./lancer_campagnes.sh                           # toutes les combinaisons
ETAPES="signature verification_signature" SIGNATURES="ed25519" ./lancer_campagnes.sh
```

Résultats : `resource_monitoring/resultats/<etape>/<algo>/<paramètres>/` (format du moniteur).
Graphiques du moniteur désactivés par défaut (lents) : `AUTO_GRAPHS=1` pour les créer.
Sous WSL, travailler dans `~/` plutôt que dans `/mnt/c/` (écriture des chunks beaucoup plus rapide).
Prérequis : `pip install cryptography psutil numpy matplotlib` (+ `util-linux` pour `flock`).

## CP-ABE (ciblage des véhicules) : BSW07, Waters11, AC17 = FAME, FABEO

Brique ajoutée dans `OEM/CPABE/` et `TCU/CPABE/` (Setup, KeyGen, Encrypt côté OEM ; Decrypt côté TCU),
avec la bibliothèque Charm-Crypto (Linux / WSL seulement). Mode d'emploi complet : `LISEZMOI_CPABE.md`.

```bash
./installer_cpabe_linux.sh                     # une fois : PBC + Charm-Crypto
python3 tester_cpabe.py                        # autorisé accepté, non autorisé refusé
cd resource_monitoring && ./lancer_campagnes_cpabe.sh && python3 resumer_resultats.py
```
