#!/usr/bin/env python3
# =============================================================================
#  RÉSUMÉ DES CAMPAGNES — un seul CSV avec les mesures de chaque algorithme
# =============================================================================
#
#  Lancer (après lancer_campagnes.sh), depuis resource_monitoring/ :
#     python3 resumer_resultats.py
#
#  Chaque programme mesuré écrit, en dernière ligne de son stdout.log, une ligne
#  « RESULTAT {...} » (temps par opération, débit, tailles). Ce script les
#  rassemble, pour toutes les campagnes et toutes les répétitions, dans :
#     resultats/mesures_algorithmes.csv       une ligne par répétition
#     resultats/mesures_algorithmes_resume.csv une ligne par campagne (médianes)
#  Les mesures de ressources (CPU, mémoire, ...) restent celles du moniteur :
#     resultats/<etape>/<algo>/<paramètres>/data/reduced_means.csv
# =============================================================================

import csv
import json
import statistics
from collections import defaultdict
from pathlib import Path

DOSSIER = Path(__file__).resolve().parent / "resultats"
lignes = []
for f in sorted(DOSSIER.glob("*/*/*/runs/run_*/attempt_*/stdout.log")):
    for texte in f.read_text(encoding="utf-8", errors="replace").splitlines():
        if texte.startswith("RESULTAT "):
            d = json.loads(texte[len("RESULTAT "):])
            d.pop("dossier", None); d.pop("fichier", None)
            rel = f.relative_to(DOSSIER).parts
            d["campagne"] = "/".join(rel[:3]); d["repetition"] = rel[4]
            lignes.append({k: (json.dumps(v) if isinstance(v, dict) else v) for k, v in d.items()})

if not lignes:
    raise SystemExit(f"Aucune ligne RESULTAT trouvée dans {DOSSIER} : lancer d'abord ./lancer_campagnes.sh")

cles = ["campagne", "repetition", "etape", "algo"] + sorted({k for l in lignes for k in l} -
                                                             {"campagne", "repetition", "etape", "algo"})
with open(DOSSIER / "mesures_algorithmes.csv", "w", newline="", encoding="utf-8") as fh:
    w = csv.DictWriter(fh, fieldnames=cles); w.writeheader(); w.writerows(lignes)

par_campagne = defaultdict(list)
for l in lignes:
    par_campagne[l["campagne"]].append(l)
resume = []
for camp, ls in sorted(par_campagne.items()):
    r = {k: ls[0][k] for k in cles if k in ls[0] and k != "repetition"}
    r["n_repetitions"] = len(ls)
    for k in cles:
        if k.endswith(("_median", "_MBps")):
            v = [float(l[k]) for l in ls if l.get(k) not in (None, "")]
            if v:
                r[k] = statistics.median(v)
    resume.append(r)
cles_r = ["campagne", "n_repetitions"] + [k for k in cles if k not in ("campagne", "repetition")]
with open(DOSSIER / "mesures_algorithmes_resume.csv", "w", newline="", encoding="utf-8") as fh:
    w = csv.DictWriter(fh, fieldnames=cles_r, extrasaction="ignore"); w.writeheader(); w.writerows(resume)

print(f"{len(lignes)} répétitions, {len(resume)} campagnes")
print(f"  -> {DOSSIER / 'mesures_algorithmes.csv'}")
print(f"  -> {DOSSIER / 'mesures_algorithmes_resume.csv'}")
