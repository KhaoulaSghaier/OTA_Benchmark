#!/usr/bin/env python3
"""
Mise à jour différentielle entre deux archives AGL (projet DB3 - benchmark crypto pour les mises à jour OTA).

Archives comparées : agl-unagi-21.0.1.tar.bz2 (V1) -> agl-unagi-21.0.2.tar.bz2 (V2),
téléchargées depuis https://download.automotivelinux.org/AGL/release/unagi/

Ce script :
  1. décompresse les deux .tar.bz2 en .tar (comparer des fichiers compressés ne donnerait rien) ;
     si on fournit directement des .tar déjà décompressés, cette étape est sautée ;
  2. crée le patch V1 -> V2 avec chaque bibliothèque Python demandée : bsdiff4 et xdelta3 ;
  3. applique chaque patch à V1 pour reconstruire V2 et vérifie le SHA-256 ;
  4. mesure pour chaque étape la durée et la mémoire maximale, et la taille du patch ;
  5. écrit resultats_differentiel.json et RESULTATS.md, puis une dernière ligne "RESULTAT {...}".

Chaque étape tourne dans un processus séparé : la mémoire mesurée est celle de cette étape seule,
et si une méthode manque de mémoire, elle est notée en échec sans arrêter les autres.

Exemple :
  python3 mise_a_jour_differentielle.py --ancienne agl-unagi-21.0.1.tar.bz2 \
      --nouvelle agl-unagi-21.0.2.tar.bz2 --dossier-sortie resultats

Dépendances : Python 3.9+, bsdiff4, xdelta3 (pip install bsdiff4 xdelta3 setuptools). Linux uniquement.
"""

import argparse
import bz2
import hashlib
import json
import multiprocessing
import os
import platform
import resource
import shutil
import sys
import time
from importlib import metadata
from pathlib import Path

MIO = 1024 * 1024
METHODES = ("bsdiff4", "xdelta3")


# ----------------------------------------------------------------- travail d'une étape (processus séparé)
def _creer(methode: str, ancienne: str, nouvelle: str, patch: str) -> None:
    if methode == "bsdiff4":
        import bsdiff4
        bsdiff4.file_diff(ancienne, nouvelle, patch)
    else:
        import xdelta3
        octets_ancienne = Path(ancienne).read_bytes()
        octets_nouvelle = Path(nouvelle).read_bytes()
        Path(patch).write_bytes(xdelta3.encode(octets_ancienne, octets_nouvelle))


def _appliquer(methode: str, ancienne: str, patch: str, sortie: str) -> None:
    if methode == "bsdiff4":
        import bsdiff4
        bsdiff4.file_patch(ancienne, sortie, patch)
    else:
        import xdelta3
        octets_ancienne = Path(ancienne).read_bytes()
        octets_patch = Path(patch).read_bytes()
        Path(sortie).write_bytes(xdelta3.decode(octets_ancienne, octets_patch))


def _processus(file_resultats, etape: str, methode: str, args: tuple) -> None:
    """Exécute une étape et renvoie sa durée et la mémoire maximale de ce processus."""
    try:
        debut = time.perf_counter()
        (_creer if etape == "creation" else _appliquer)(methode, *args)
        duree = time.perf_counter() - debut
        memoire_mio = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024   # Linux : Kio -> Mio
        file_resultats.put({"ok": True, "duree_s": round(duree, 2), "memoire_max_mio": round(memoire_mio, 1)})
    except MemoryError:
        file_resultats.put({"ok": False, "erreur": "mémoire insuffisante (MemoryError)"})
    except Exception as e:  # noqa: BLE001
        file_resultats.put({"ok": False, "erreur": f"{type(e).__name__}: {e}"})


def lancer_etape(etape: str, methode: str, *args: str) -> dict:
    contexte = multiprocessing.get_context("spawn")
    file_resultats = contexte.Queue()
    p = contexte.Process(target=_processus, args=(file_resultats, etape, methode, args))
    p.start()
    p.join()
    if not file_resultats.empty():
        return file_resultats.get()
    return {"ok": False, "erreur": f"processus arrêté (code {p.exitcode}) : mémoire insuffisante probable"}


# ----------------------------------------------------------------- outils
def sha256_fichier(chemin: Path) -> str:
    h = hashlib.sha256()
    with open(chemin, "rb") as f:
        while bloc := f.read(MIO):
            h.update(bloc)
    return h.hexdigest()


def decompresser_bz2(source: Path, cible: Path) -> None:
    with bz2.open(source, "rb") as entree, open(cible, "wb") as sortie:
        shutil.copyfileobj(entree, sortie, MIO)


def preparer_tar(source: Path, cible: Path) -> tuple[Path, bool]:
    """Renvoie (chemin du .tar, True si créé par le script). Un .tar fourni est utilisé tel quel."""
    if source.suffix == ".bz2":
        decompresser_bz2(source, cible)
        return cible, True
    return source, False


def ram_totale_mio() -> float:
    with open("/proc/meminfo") as f:
        for ligne in f:
            if ligne.startswith("MemTotal:"):
                return round(int(ligne.split()[1]) / 1024, 1)
    return 0.0


def version_bibliotheque(nom: str) -> str:
    try:
        return metadata.version(nom)
    except metadata.PackageNotFoundError:
        return "inconnue"


def duree_lisible(secondes: float) -> str:
    return f"{secondes:.1f} s" if secondes < 60 else f"{int(secondes // 60)} min {int(secondes % 60)} s"


def ecrire_markdown(res: dict, chemin: Path) -> None:
    complete = res["nouvelle_reference_octets"]
    lignes = [
        "# Résultats : mise à jour différentielle V1 → V2",
        "",
        "Archives : `agl-unagi-21.0.1.tar.bz2` (V1) et `agl-unagi-21.0.2.tar.bz2` (V2), "
        "https://download.automotivelinux.org/AGL/release/unagi/",
        f"Mesures du {res['date']}, un seul passage. Bibliothèques Python : "
        + ", ".join(f"{k} {v}" for k, v in res["versions"].items()) + ".",
        "",
        f"- {res['nom_reference']}, ce que le véhicule téléchargerait sans patch : "
        f"{complete} octets ({complete / MIO:.1f} Mio)",
        f"- V1 et V2 décompressées (`.tar`) : {res['ancienne_tar_octets']} et {res['nouvelle_tar_octets']} octets "
        f"({res['nouvelle_tar_octets'] / MIO:.1f} Mio pour V2)",
        "",
        "| Méthode | Patch (octets) | Patch / V2 complète | Création | Application | Vérification SHA-256 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for nom, m in res["methodes"].items():
        if not m.get("ok"):
            lignes.append(f"| {nom} | échec | - | - | - | {m.get('erreur', 'erreur')} |")
            continue
        verif = "identique" if m["reconstruction_identique"] else "DIFFÉRENTE"
        lignes.append(
            f"| {nom} | {m['patch_octets']} ({m['patch_octets'] / MIO:.1f} Mio) | {m['patch_pourcent_de_nouvelle_tar_bz2']} % "
            f"| {duree_lisible(m['creation']['duree_s'])}, {m['creation']['memoire_max_mio']} Mio "
            f"| {duree_lisible(m['application']['duree_s'])}, {m['application']['memoire_max_mio']} Mio | {verif} |")
    lignes += [
        "",
        f"SHA-256 de V2 (`.tar`) : `{res['sha256_nouvelle_tar']}`",
        "",
        f"Machine : {res['machine']['systeme']}, {res['machine']['cpu']} cœurs, {res['machine']['ram_mio']} Mio de RAM.",
        "Les durées et la mémoire sont celles de chaque étape (processus séparé, hors décompression).",
        "",
    ]
    chemin.write_text("\n".join(lignes), encoding="utf-8")


# ----------------------------------------------------------------- programme principal
def main() -> None:
    p = argparse.ArgumentParser(description="Mise à jour différentielle V1 -> V2 (bsdiff4 et xdelta3)")
    p.add_argument("--ancienne", required=True, type=Path, help="V1 : agl-unagi-21.0.1.tar.bz2 ou .tar")
    p.add_argument("--nouvelle", required=True, type=Path, help="V2 : agl-unagi-21.0.2.tar.bz2 ou .tar")
    p.add_argument("--nouvelle-compressee", type=Path, default=None,
                   help="V2 en .tar.bz2 (taille de référence si --nouvelle est un .tar)")
    p.add_argument("--dossier-sortie", type=Path, default=Path("."), help="où écrire patchs et résultats")
    p.add_argument("--methodes", default=",".join(METHODES), help="liste séparée par des virgules (défaut : bsdiff4,xdelta3)")
    p.add_argument("--garder-fichiers", action="store_true", help="garder les .tar créés par le script et les V2 reconstruites")
    args = p.parse_args()

    methodes = [m.strip() for m in args.methodes.split(",") if m.strip()]
    inconnues = [m for m in methodes if m not in METHODES]
    if inconnues:
        sys.exit(f"ERREUR : méthode inconnue {inconnues} (choix : {', '.join(METHODES)})")
    for chemin in (args.ancienne, args.nouvelle):
        if not chemin.is_file():
            sys.exit(f"ERREUR : fichier introuvable : {chemin}")

    sortie = args.dossier_sortie
    sortie.mkdir(parents=True, exist_ok=True)
    print("Préparation des .tar (décompression si .tar.bz2) ...", flush=True)
    tar_ancienne, cree_v1 = preparer_tar(args.ancienne, sortie / "v1.tar")
    tar_nouvelle, cree_v2 = preparer_tar(args.nouvelle, sortie / "v2.tar")
    sha_nouvelle = sha256_fichier(tar_nouvelle)
    reference = args.nouvelle_compressee or (args.nouvelle if args.nouvelle.suffix == ".bz2" else None)
    if reference is not None:
        taille_complete, nom_reference = reference.stat().st_size, "V2 complète compressée (.tar.bz2)"
    else:
        taille_complete, nom_reference = tar_nouvelle.stat().st_size, "V2 complète (.tar non compressé)"

    resultat = {
        "date": time.strftime("%d/%m/%Y"),
        "nom_reference": nom_reference,
        "nouvelle_reference_octets": taille_complete,
        "ancienne_tar_octets": tar_ancienne.stat().st_size,
        "nouvelle_tar_octets": tar_nouvelle.stat().st_size,
        "sha256_nouvelle_tar": sha_nouvelle,
        "machine": {"systeme": platform.system(), "cpu": os.cpu_count(), "ram_mio": ram_totale_mio()},
        "versions": {nom: version_bibliotheque(nom) for nom in methodes},
        "methodes": {},
    }

    for methode in methodes:
        patch = sortie / f"v1_v2.{methode}.patch"
        reconstruite = sortie / f"v2_reconstruite_{methode}.tar"
        print(f"[{methode}] création du patch ...", flush=True)
        creation = lancer_etape("creation", methode, str(tar_ancienne), str(tar_nouvelle), str(patch))
        if not creation["ok"]:
            resultat["methodes"][methode] = {"ok": False, "erreur": creation["erreur"]}
            print(f"[{methode}] ÉCHEC : {creation['erreur']}")
            continue
        print(f"[{methode}] application du patch ...", flush=True)
        application = lancer_etape("application", methode, str(tar_ancienne), str(patch), str(reconstruite))
        if not application["ok"]:
            resultat["methodes"][methode] = {"ok": False, "erreur": application["erreur"]}
            print(f"[{methode}] ÉCHEC : {application['erreur']}")
            continue
        identique = sha256_fichier(reconstruite) == sha_nouvelle
        taille_patch = patch.stat().st_size
        resultat["methodes"][methode] = {
            "ok": True,
            "patch_octets": taille_patch,
            "patch_pourcent_de_nouvelle_tar_bz2": round(100 * taille_patch / taille_complete, 2),
            "economie_pourcent_vs_tar_bz2": round(100 * (1 - taille_patch / taille_complete), 2),
            "creation": {k: creation[k] for k in ("duree_s", "memoire_max_mio")},
            "application": {k: application[k] for k in ("duree_s", "memoire_max_mio")},
            "reconstruction_identique": identique,
        }
        print(f"[{methode}] patch {taille_patch} octets, reconstruction identique : {'OUI' if identique else 'NON'}")
        if not args.garder_fichiers:
            reconstruite.unlink()

    if not args.garder_fichiers:
        if cree_v1:
            tar_ancienne.unlink()
        if cree_v2:
            tar_nouvelle.unlink()

    (sortie / "resultats_differentiel.json").write_text(
        json.dumps(resultat, indent=2, ensure_ascii=False), encoding="utf-8")
    ecrire_markdown(resultat, sortie / "RESULTATS.md")
    print("\nRésultats écrits dans", sortie / "RESULTATS.md")
    print("RESULTAT " + json.dumps(resultat, ensure_ascii=False))
    if any(m.get("ok") and not m["reconstruction_identique"] for m in resultat["methodes"].values()):
        sys.exit(1)


if __name__ == "__main__":
    main()
