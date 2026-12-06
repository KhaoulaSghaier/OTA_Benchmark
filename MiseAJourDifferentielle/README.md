# Mise à jour différentielle V1 → V2 (projet DB3)

Ce dossier contient le code et les résultats de la mise à jour différentielle entre deux images AGL pour Raspberry Pi 4.

## Contenu
- `mise_a_jour_differentielle.py` : crée le patch V1 → V2, le réapplique, vérifie le SHA-256 et mesure taille, temps et mémoire.
- `RESULTATS.md` : les chiffres obtenus (taille du patch, temps, mémoire, vérification).
- Les deux images `.ext4.xz` (V1 = AGL Unagi 21.0.1, V2 = 21.0.2) téléchargées depuis https://download.automotivelinux.org/AGL/release/.

## Utilisation (Ubuntu ou WSL)
Installer l'outil :

    sudo apt install xdelta3

Décompresser les images en gardant les `.xz` (environ 5,1 Go chacune) :

    xz -dk v1.ext4.xz v2.ext4.xz

Lancer le script :

    python3 mise_a_jour_differentielle.py --ancienne v1.ext4 --nouvelle v2.ext4 --nouvelle-compressee v2.ext4.xz

Il écrit `v1_v2.xd3` (le patch) et `resultats_differentiel.json`, puis affiche une ligne `RESULTAT {...}`.

## Choix de l'outil
Le script appelle l'outil xdelta3 en ligne de commande (via `subprocess`).
- bsdiff demande environ 17 fois la taille du fichier de départ en mémoire (page man), soit environ 86 Go ici. La machine de test n'a que 7,4 Gio.
- Les bibliothèques Python `bsdiff4` et `xdelta3` travaillent sur des fichiers entiers en mémoire, ce qui ne tient pas pour des images de 5 Go (à confirmer avec l'encadrant).
- xdelta3 travaille par fenêtres : l'option `-B 1073741824` fixe une fenêtre de référence de 1 Gio.

## À ne pas versionner
Les images (`.xz` et `.ext4`) et le patch (83 Mo) sont trop gros pour GitHub. Seuls le code et les résultats y sont déposés.
