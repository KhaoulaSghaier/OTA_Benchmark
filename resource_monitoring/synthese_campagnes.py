#!/usr/bin/env python3
# =============================================================================
#  SYNTHÈSE DES CAMPAGNES — un seul tableau pour toutes les mesures
# =============================================================================
#
#  Lancer :  python3 synthese_campagnes.py            (après ./lancer_campagnes.sh)
#            python3 synthese_campagnes.py --resultats autre_dossier
#
#  Lit chaque campagne de resultats/<etape>/<algo>/<paramètres>/ et regroupe :
#    - les mesures du moniteur de David (data/reduced_means.csv, moyenne ± écart-type
#      entre répétitions) : durée réelle, temps CPU utilisateur / système, mémoire max ;
#    - les mesures de la brique (dernière ligne « RESULTAT {...} » de chaque stdout.log,
#      médiane entre répétitions) : temps par opération, débit, tailles.
#  Écrit resultats/synthese.csv (une ligne par campagne). Ne modifie rien d'autre.
# =============================================================================

import argparse
import csv
import json
import statistics
from pathlib import Path

MONITEUR = {"wall_s": "duree_reelle_s", "user_s": "cpu_utilisateur_s",
            "sys_s": "cpu_systeme_s", "max_rss_kib": "memoire_max_KiB"}
IGNORES = {"etape", "algo", "dossier", "fichier", "resultat", "cle_publique_octets", "repetitions"}


def mesures_moniteur(dossier: Path) -> dict:
    f = dossier / "data" / "reduced_means.csv"
    out = {}
    if f.exists():
        for r in csv.DictReader(f.open(encoding="utf-8")):
            if r["level"] == "overall" and r["scope"] == "execution" and r["metric"] in MONITEUR:
                nom = MONITEUR[r["metric"]]
                out[nom] = float(r["mean"])
                out[nom + "_ecart_type"] = float(r["stddev"] or 0)
                out["repetitions_moniteur"] = int(r["samples"])
    return out


def mesures_brique(dossier: Path) -> dict:
    lignes = []
    for log in sorted(dossier.glob("runs/run_*/attempt_*/stdout.log")):
        for l in log.read_text(encoding="utf-8", errors="replace").splitlines():
            if l.startswith("RESULTAT "):
                lignes.append(json.loads(l[len("RESULTAT "):]))
    if not lignes:
        return {}
    out = {"algo": lignes[-1].get("algo", ""), "resultat": lignes[-1].get("resultat", "OK")}
    for k, v in lignes[-1].items():
        if k in IGNORES:
            continue
        valeurs = [x[k] for x in lignes if isinstance(x.get(k), (int, float)) and not isinstance(x.get(k), bool)]
        out[k] = statistics.median(valeurs) if valeurs else v
    cle = lignes[-1].get("cle_publique_octets")
    if isinstance(cle, dict):
        for fmt, taille in cle.items():
            out[f"cle_publique_{fmt}_octets"] = taille
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--resultats", default=str(Path(__file__).resolve().parent / "resultats"))
    a = ap.parse_args()
    racine = Path(a.resultats)
    lignes = []
    for exp in sorted(racine.glob("*/*/*/experiment.json")):
        d = exp.parent
        etape, algo, params = d.relative_to(racine).parts
        lignes.append({"etape": etape, "brique": algo, "parametres": params,
                       **mesures_brique(d), **mesures_moniteur(d)})
    if not lignes:
        raise SystemExit(f"Aucune campagne trouvée dans {racine}")
    colonnes = []
    for l in lignes:
        colonnes += [k for k in l if k not in colonnes]
    sortie = racine / "synthese.csv"
    with sortie.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=colonnes)
        w.writeheader()
        w.writerows(lignes)
    print(f"{len(lignes)} campagnes -> {sortie}")
    for l in lignes:
        t = next((f"{l[k]:.3f} {k.split('_')[-2]}" for k in l
                  if k.endswith(("_ms_median", "_us_median")) and isinstance(l[k], float)), "")
        print(f"  {l['etape']:<28} {l['brique']:<11} {l['parametres']:<14} {t:<16} "
              f"mémoire max {l.get('memoire_max_KiB', 0) / 1024:7.1f} MiB  {l.get('resultat', '')}")


if __name__ == "__main__":
    main()
