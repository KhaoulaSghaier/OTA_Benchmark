# Résultats : mise à jour différentielle V1 → V2

Images : AGL Unagi 21.0.1 (V1) et 21.0.2 (V2), `agl-ivi-demo-qt-raspberrypi4-64`, format ext4.
Outil : xdelta3, options `-e -9 -B 1073741824`. Mesures du 5 décembre 2026, un seul passage.

| Mesure | Valeur |
| --- | --- |
| **Taille du patch** | **83 131 058 octets (79,3 Mio)** |
| V2 complète compressée (V2.xz) | 686 031 860 octets (654,3 Mio) |
| Patch par rapport à V2.xz | **12,1 %** (économie d'environ 88 %) |
| Patch par rapport à V2 décompressée (≈ 5 208 Mio) | ≈ 1,5 % |
| Création du patch (serveur) | 3 min 1 s, mémoire maximale 2,05 Gio |
| Application du patch (véhicule) | 24 s, mémoire maximale 1,02 Gio |
| Vérification | SHA-256 de V2 et de V2 reconstruite identiques |

SHA-256 de V2 : `241d70d555158fb99e785b3e375b69fec8cf813427f150f68b94d6826455268f`

## Lecture
- Le véhicule télécharge environ 83 Mo au lieu de 654 Mo pour la mise à jour complète.
- L'application du patch est bien plus rapide et légère que sa création.
- bsdiff n'a pas pu être utilisé : il demanderait environ 86 Go de RAM pour ces images (d'après sa page man).

## Machine et version
Portable ASUS, WSL2 Ubuntu avec 7,4 Gio de RAM. Version de xdelta3 : Xdelta version 3.0.11
Le script `mise_a_jour_differentielle.py` enregistre ces informations automatiquement dans `resultats_differentiel.json`.