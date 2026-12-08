# Résultats : mise à jour différentielle V1 → V2

Archives : `agl-unagi-21.0.1.tar.bz2` (V1) et `agl-unagi-21.0.2.tar.bz2` (V2), https://download.automotivelinux.org/AGL/release/unagi/
Mesures du 08/12/2026, un seul passage. Bibliothèques Python : bsdiff4 1.4.4, xdelta3 0.0.5.

- V2 complète compressée (.tar.bz2), ce que le véhicule téléchargerait sans patch : 61583393 octets (58.7 Mio)
- V1 et V2 décompressées (`.tar`) : 357294080 et 358666240 octets (342.1 Mio pour V2)

| Méthode | Patch (octets) | Patch / V2 complète | Création | Application | Vérification SHA-256 |
| --- | --- | --- | --- | --- | --- |
| bsdiff4 | 379200 (0.4 Mio) | 0.62 % | 4 min 38 s, 5838.7 Mio | 5.2 s, 1223.0 Mio | identique |
| xdelta3 | 1525408 (1.5 Mio) | 2.48 % | 10.3 s, 2892.1 Mio | 0.8 s, 1063.0 Mio | identique |

SHA-256 de V2 (`.tar`) : `56666d503dc7dfea3483de777ef1134de15d2f911d4e3edd16d4ecc3f54a7e61`

Machine : Linux, 2 cœurs, 8023.7 Mio de RAM (plus 6 Gio de swap ajoutés pour bsdiff4, voir ci-dessous).
Les durées et la mémoire sont celles de chaque étape (processus séparé, hors décompression).

## Lecture des résultats
- Sur ces deux archives (sources AGL, 48 000 fichiers environ), le patch `bsdiff4` fait 379 200 octets : 0,62 % de la V2 compressée à télécharger (58,7 Mio), soit environ 99,4 % d'économie.
- Le patch `xdelta3` est environ 4 fois plus gros (1 525 408 octets, 2,48 %), mais il est créé 27 fois plus vite (10 s contre 4 min 38 s) et avec deux fois moins de mémoire.
- Les deux patchs, appliqués à V1, redonnent exactement V2 (même SHA-256).
- Les deux patchs sont bien en dessous du maximum de 64 Mo par paquet du cours.
- `bsdiff4` a demandé environ 5,8 Gio de mémoire pour une V1 de 341 Mio (environ 17 fois, comme annoncé). Lors du test, la machine de 8 Go a dû utiliser 6 Gio de swap ; sans swap le processus a été tué (mémoire insuffisante). Sur un poste avec moins de 8 Go de RAM libre, utiliser `xdelta3`.
- Les durées sont celles d'un seul passage sur une machine cloud à 2 cœurs : elles donnent un ordre de grandeur.
