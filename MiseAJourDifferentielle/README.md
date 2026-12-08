# Mise à jour différentielle V1 → V2 (projet DB3)

Ce dossier contient le code et les résultats de la mise à jour différentielle entre deux images AGL pour Raspberry Pi 4 : AGL Unagi 21.0.1 (V1) et 21.0.2 (V2).

## Contenu
- `mise_a_jour_differentielle.py` : crée le patch V1 → V2, le réapplique, vérifie le SHA-256 et mesure taille, temps et mémoire.
- `RESULTATS.md` : les chiffres obtenus (taille du patch, temps, mémoire, vérification).
- `.gitignore` : empêche d'envoyer par erreur les images et le patch dans le dépôt.
- Les deux images `.ext4.xz` ne sont pas dans le dépôt. Elles sont téléchargées depuis https://download.automotivelinux.org/AGL/release/.

## Utilisation (Windows 11 + WSL2 Ubuntu)

Installer les outils (xz pour décompresser, xdelta3 pour le patch) :

    sudo apt update && sudo apt install -y xz-utils zstd xdelta3 bsdiff

Créer un dossier de travail et y copier les deux images (remplacer le chemin par celui des images ; ici, le dossier `MAJ` sous Windows). Les noms sont simplifiés pour éviter les parenthèses :

    mkdir -p ~/ota && cd ~/ota
    cp "/mnt/c/Users/<utilisateur>/.../MAJ/agl-ivi-demo-qt-raspberrypi4-64(V1).ext4.xz" v1.ext4.xz
    cp "/mnt/c/Users/<utilisateur>/.../MAJ/agl-ivi-demo-qt-raspberrypi4-64(V2).ext4.xz" v2.ext4.xz

Voir la taille décompressée avant de décompresser (environ 5,1 Go chacune, prévoir assez de place disque) :

    xz -l v1.ext4.xz v2.ext4.xz

Décompresser en gardant les fichiers `.xz` (option `-k`) :

    xz -dk v1.ext4.xz v2.ext4.xz

Lancer le script (depuis `~/ota`) :

    python3 /mnt/c/Users/<utilisateur>/.../MAJ/mise_a_jour_differentielle.py --ancienne v1.ext4 --nouvelle v2.ext4 --nouvelle-compressee v2.ext4.xz --dossier-sortie resultats

Il écrit le patch `v1_v2.xd3` et `resultats_differentiel.json` dans `resultats/`, puis affiche une ligne `RESULTAT {...}`.

Pour refaire le test, supprimer l'ancien dossier de résultats (facultatif, le script écrase les fichiers) :

    rm -rf ~/ota/resultats

## Choix de l'outil
Le script appelle l'outil xdelta3 en ligne de commande (via `subprocess`).
- bsdiff demande environ 17 fois la taille du fichier de départ en mémoire (page man), soit environ 86 Go ici. La machine de test n'a que 7,4 Gio.
- Les bibliothèques Python `bsdiff4` et `xdelta3` travaillent sur des fichiers entiers en mémoire, ce qui ne tient pas pour des images de 5 Go (à confirmer avec l'encadrant).
- xdelta3 travaille par fenêtres : l'option `-B 1073741824` fixe une fenêtre de référence de 1 Gio.

## À ne pas versionner
Les images (`.xz` et `.ext4`) et le patch (83 Mo) sont trop gros pour GitHub. Seuls le code et les résultats y sont déposés.
