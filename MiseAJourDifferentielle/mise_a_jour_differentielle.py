#!/usr/bin/env python3
"""
Mise à jour différentielle V1 -> V2 (projet DB3 - benchmark crypto pour les mises à jour OTA).

Ce script :
  1. crée un patch (V1 -> V2) avec l'outil xdelta3 ;
  2. applique le patch à V1 pour reconstruire V2 ;
  3. vérifie que la V2 reconstruite est identique à la vraie V2 (SHA-256) ;
  4. mesure la taille du patch, le temps et la mémoire maximale de chaque étape ;
  5. écrit les résultats dans un fichier JSON et affiche une dernière ligne
     "RESULTAT {...}" (même convention que les autres programmes du projet).

Exemple :
  python3 mise_a_jour_differentielle.py --ancienne v1.ext4 --nouvelle v2.ext4 \
      --nouvelle-compressee v2.ext4.xz

Dépendances : Python 3.9+ (bibliothèque standard seulement) et l'outil xdelta3
(sous Ubuntu / WSL : sudo apt install xdelta3). Linux uniquement (mesure de mémoire via wait4).
"""

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

FENETRE_DEFAUT = 1024 ** 3   # fenêtre de référence xdelta3 (-B) : 1 Gio
NIVEAU_DEFAUT = 9            # niveau de compression xdelta3 (-1 à -9)
MIO = 1024 * 1024


def sha256_fichier(chemin: Path) -> str:
    """Empreinte SHA-256 d'un fichier, lue par blocs de 1 Mio (les images font plusieurs Go)."""
    h = hashlib.sha256()
    with open(chemin, "rb") as f:
        while bloc := f.read(MIO):
            h.update(bloc)
    return h.hexdigest()


def lancer_et_mesurer(commande: list) -> dict:
    """Lance une commande et renvoie son temps réel et sa mémoire maximale (celles de CE processus)."""
    debut = time.perf_counter()
    processus = subprocess.Popen(commande, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    _, statut, ressources = os.wait4(processus.pid, 0)   # ressources du processus enfant seulement
    duree = time.perf_counter() - debut
    code = os.waitstatus_to_exitcode(statut)
    erreur = processus.stderr.read().decode(errors="replace") if processus.stderr else ""
    if code != 0:
        sys.exit(f"ERREUR : {' '.join(commande)}\ncode de sortie {code}\n{erreur}")
    return {
        "duree_s": round(duree, 2),
        "cpu_s": round(ressources.ru_utime + ressources.ru_stime, 2),
        "memoire_max_mio": round(ressources.ru_maxrss / 1024, 1),   # Linux : ru_maxrss est en Kio
    }


def version_xdelta3() -> str:
    try:
        sortie = subprocess.run(["xdelta3", "-V"], capture_output=True, text=True)
        texte = (sortie.stdout + sortie.stderr).strip()
        return texte.splitlines()[0] if texte else "inconnue"
    except OSError:
        return "inconnue"


def ram_totale_mio() -> float:
    with open("/proc/meminfo") as f:
        for ligne in f:
            if ligne.startswith("MemTotal:"):
                return round(int(ligne.split()[1]) / 1024, 1)
    return 0.0


def main() -> None:
    p = argparse.ArgumentParser(description="Mise à jour différentielle V1 -> V2 avec xdelta3")
    p.add_argument("--ancienne", required=True, type=Path, help="image V1 décompressée (ex. v1.ext4)")
    p.add_argument("--nouvelle", required=True, type=Path, help="image V2 décompressée (ex. v2.ext4)")
    p.add_argument("--nouvelle-compressee", type=Path,
                   help="V2 complète compressée (ex. v2.ext4.xz) : sert de comparaison à armes égales")
    p.add_argument("--dossier-sortie", type=Path, default=Path("."),
                   help="où écrire le patch et les résultats (défaut : dossier courant)")
    p.add_argument("--fenetre", type=int, default=FENETRE_DEFAUT,
                   help="fenêtre de référence xdelta3 en octets, option -B (défaut : 1 Gio)")
    p.add_argument("--niveau", type=int, default=NIVEAU_DEFAUT, choices=range(0, 10),
                   help="niveau de compression xdelta3 (défaut : 9)")
    p.add_argument("--garder-reconstruite", action="store_true",
                   help="ne pas supprimer l'image V2 reconstruite (environ 5 Go)")
    args = p.parse_args()

    if shutil.which("xdelta3") is None:
        sys.exit("ERREUR : xdelta3 est introuvable (sudo apt install xdelta3).")
    for chemin in (args.ancienne, args.nouvelle):
        if not chemin.is_file():
            sys.exit(f"ERREUR : fichier introuvable : {chemin}")

    args.dossier_sortie.mkdir(parents=True, exist_ok=True)
    patch = args.dossier_sortie / "v1_v2.xd3"
    reconstruite = args.dossier_sortie / "v2_reconstruite.ext4"
    fenetre = ["-B", str(args.fenetre)]

    print("1/3 Création du patch ...", flush=True)
    creation = lancer_et_mesurer(["xdelta3", "-e", f"-{args.niveau}", *fenetre, "-f",
                                  "-s", str(args.ancienne), str(args.nouvelle), str(patch)])

    print("2/3 Application du patch à V1 ...", flush=True)
    application = lancer_et_mesurer(["xdelta3", "-d", *fenetre, "-f",
                                     "-s", str(args.ancienne), str(patch), str(reconstruite)])

    print("3/3 Vérification SHA-256 ...", flush=True)
    sha_nouvelle = sha256_fichier(args.nouvelle)
    sha_reconstruite = sha256_fichier(reconstruite)
    identique = sha_nouvelle == sha_reconstruite

    taille_patch = patch.stat().st_size
    taille_nouvelle = args.nouvelle.stat().st_size
    resultat = {
        "outil": "xdelta3",
        "version_outil": version_xdelta3(),
        "options": f"-e -{args.niveau} -B {args.fenetre}",
        "machine": {"systeme": platform.platform(), "cpu": os.cpu_count(), "ram_mio": ram_totale_mio()},
        "ancienne_octets": args.ancienne.stat().st_size,
        "nouvelle_octets": taille_nouvelle,
        "patch_octets": taille_patch,
        "patch_pourcent_de_nouvelle_decompressee": round(100 * taille_patch / taille_nouvelle, 2),
        "creation": creation,
        "application": application,
        "sha256_nouvelle": sha_nouvelle,
        "sha256_reconstruite": sha_reconstruite,
        "reconstruction_identique": identique,
    }
    if args.nouvelle_compressee:
        complete = args.nouvelle_compressee.stat().st_size
        resultat["nouvelle_compressee_octets"] = complete
        resultat["patch_pourcent_de_nouvelle_compressee"] = round(100 * taille_patch / complete, 2)
        resultat["economie_pourcent_vs_compressee"] = round(100 * (1 - taille_patch / complete), 2)

    if not args.garder_reconstruite:
        reconstruite.unlink()

    (args.dossier_sortie / "resultats_differentiel.json").write_text(
        json.dumps(resultat, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"\nPatch : {taille_patch} octets ({taille_patch / MIO:.1f} Mio)")
    print(f"Création : {creation['duree_s']} s, {creation['memoire_max_mio']} Mio max")
    print(f"Application : {application['duree_s']} s, {application['memoire_max_mio']} Mio max")
    print("Reconstruction identique à V2 :", "OUI" if identique else "NON")
    print("RESULTAT " + json.dumps(resultat, ensure_ascii=False))
    if not identique:
        sys.exit(1)


if __name__ == "__main__":
    main()
