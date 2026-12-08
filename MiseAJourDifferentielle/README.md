# Mise à jour différentielle V1 → V2 (projet DB3)

Ce dossier contient le code et les résultats de la mise à jour différentielle entre deux versions d'AGL Unagi :
`agl-unagi-21.0.1.tar.bz2` (V1) et `agl-unagi-21.0.2.tar.bz2` (V2), 59 Mo chacune, disponibles sur
https://download.automotivelinux.org/AGL/release/unagi/

## Contenu
- `mise_a_jour_differentielle.py` : décompresse les deux archives, crée le patch V1 → V2 avec les bibliothèques Python `bsdiff4` et `xdelta3`, le réapplique, vérifie le SHA-256 et mesure taille, temps et mémoire.
- `RESULTATS.md` : les chiffres obtenus, générés par le script.
- `resultats/` : les deux patchs (`v1_v2.bsdiff4.patch`, `v1_v2.xdelta3.patch`, moins de 2 Mo au total) et le JSON des mesures.
- `.gitignore` : empêche d'envoyer par erreur les archives et les fichiers `.tar` dans le dépôt.

## Utilisation (Windows 11 + WSL2 Ubuntu)

Installer Python, l'outil de téléchargement et les bibliothèques (dans un environnement virtuel) :

    sudo apt update && sudo apt install -y python3 python3-venv wget
    mkdir -p ~/ota && cd ~/ota
    python3 -m venv venv
    venv/bin/pip install bsdiff4 xdelta3 setuptools

(`setuptools` est nécessaire à `xdelta3` avec Python 3.12 ou plus récent.)

Télécharger les deux archives et leurs sommes de contrôle, puis vérifier les téléchargements :

    wget https://download.automotivelinux.org/AGL/release/unagi/agl-unagi-21.0.1.tar.bz2
    wget https://download.automotivelinux.org/AGL/release/unagi/agl-unagi-21.0.1.tar.bz2.sha256sum
    wget https://download.automotivelinux.org/AGL/release/unagi/agl-unagi-21.0.2.tar.bz2
    wget https://download.automotivelinux.org/AGL/release/unagi/agl-unagi-21.0.2.tar.bz2.sha256sum
    sha256sum -c agl-unagi-21.0.1.tar.bz2.sha256sum agl-unagi-21.0.2.tar.bz2.sha256sum

Lancer le script (depuis `~/ota`, en adaptant le chemin du script) :

    venv/bin/python /chemin/vers/mise_a_jour_differentielle.py --ancienne agl-unagi-21.0.1.tar.bz2 --nouvelle agl-unagi-21.0.2.tar.bz2 --dossier-sortie resultats

Si les archives sont déjà décompressées (`.tar`), on les passe directement : le script saute la décompression et ne supprime jamais les fichiers fournis. Pour comparer le patch à la V2 compressée, ajouter `--nouvelle-compressee agl-unagi-21.0.2.tar.bz2` :

    venv/bin/python /chemin/vers/mise_a_jour_differentielle.py --ancienne agl-unagi-21.0.1.tar --nouvelle agl-unagi-21.0.2.tar --nouvelle-compressee agl-unagi-21.0.2.tar.bz2 --dossier-sortie resultats

Le script écrit dans `resultats/` : `RESULTATS.md` (à copier à côté du README), `resultats_differentiel.json` et un patch par méthode (`v1_v2.bsdiff4.patch`, `v1_v2.xdelta3.patch`). Il termine par une ligne `RESULTAT {...}`. Pour refaire le test, supprimer l'ancien dossier (facultatif, le script écrase les fichiers) :

    rm -rf ~/ota/resultats

## Principe
1. Les archives sont décompressées en `.tar` (sauf si on fournit déjà des `.tar`) : comparer des fichiers compressés ne donnerait presque rien en commun.
2. Chaque bibliothèque compare V2 à V1 et ne garde que les différences : c'est le patch.
3. Le patch est appliqué à V1 : on doit retrouver exactement V2 (même SHA-256).
4. Chaque étape tourne dans un processus séparé, ce qui donne la durée et la mémoire maximale de cette étape seule. Si une méthode manque de mémoire, elle est notée en échec sans arrêter l'autre.

## Résultats (résumé)
Détail complet dans `RESULTATS.md` et `resultats/resultats_differentiel.json` ; les deux patchs obtenus sont dans `resultats/`.

| Méthode | Patch | Part de la V2 compressée (58,7 Mio) | Création | Mémoire max |
| --- | --- | --- | --- | --- |
| bsdiff4 | 379 200 octets | 0,62 % | 4 min 38 s | 5,8 Gio |
| xdelta3 | 1 525 408 octets | 2,48 % | 10 s | 2,9 Gio |

Les deux patchs redonnent exactement V2 (même SHA-256). `bsdiff4` donne le patch le plus petit, `xdelta3` est beaucoup plus rapide et moins gourmand en mémoire.

## Mémoire
- `bsdiff4` lit les deux fichiers en entier et construit un index de V1 : environ 17 fois la taille de V1 (ici 341 Mio, soit environ 5,8 Gio mesurés).
- `xdelta3` (bibliothèque Python) prend des octets en mémoire : `encode(original: bytes, new_value: bytes)` ; environ 2,9 Gio ici.
- Si `bsdiff4` est tué par manque de mémoire dans WSL (le script note alors « échec » et continue avec `xdelta3`), augmenter la mémoire dans `%UserProfile%\.wslconfig` (sous Windows) :

      [wsl2]
      memory=12GB
      swap=8GB

  puis, dans PowerShell : `wsl --shutdown`, et relancer le script.

## Test complémentaire : images Raspberry Pi 4 complètes
Un premier test, hors sujet demandé, a porté sur les images ext4 complètes `agl-ivi-demo-qt-raspberrypi4-64` (5,1 Go chacune une fois décompressées), avec l'outil xdelta3 en ligne de commande (`-e -9 -B 1073741824`) :
- patch de 83 131 058 octets, soit 12,1 % de V2.xz complète (686 031 860 octets) ;
- création en 3 min 1 s (2,05 Gio de mémoire maximale), application en 24 s (1,02 Gio) ;
- SHA-256 de V2 et de V2 reconstruite identiques ;
- bsdiff impossible sur ces images (environ 86 Go de mémoire nécessaires).

## À ne pas versionner
Les archives et les fichiers `.tar` ne sont pas envoyés dans le dépôt (voir `.gitignore`). Seuls le code, le README, les résultats et les deux petits patchs y sont déposés.
