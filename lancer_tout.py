#!/usr/bin/env python3
# =============================================================================
#  LANCER TOUT — toutes les briques avec le même N, puis une comparaison globale
# =============================================================================
#
#  Lancer :  python lancer_tout.py --n 100            (N = 100 exécutions par combinaison)
#            python lancer_tout.py                    (N demandé au clavier)
#            python lancer_tout.py --n 10 --quick     (test rapide : paquets de 1 et 4 MB)
#            python lancer_tout.py --n 10 --matrice   (Stage 1 + toutes les combinaisons digest × chiffrement)
#
#  Ce script exécute, l'une après l'autre et sur la MÊME machine :
#     1. OEM/Chiffrement/Aes128/automatisation.py           Stage 1, brique de chiffrement
#     2. OEM/Chiffrement/Aes256/automatisation.py           Stage 1, brique de chiffrement
#     3. OEM/Chiffrement/Chacha20Poly1305/automatisation.py Stage 1, brique de chiffrement
#     4. OEM/Hash/MerkleTree/automatisation.py              Stage 1, brique de digest (sur chunks AES-128)
#     5. OEM/Hash/ChaineHash/automatisation.py              Stage 1, brique de digest (sur chunks AES-128)
#     6. OEM/Hash/FlatHashList/automatisation.py            Stage 1, brique de digest (sur chunks AES-128)
#     7. OEM/Signature/Ed25519/automatisation.py            Stage 1, manifest signature + payload ChaCha20
#  Chaque brique écrit ses résultats dans OEM/resultats/csv/<brique>/ et
#  OEM/resultats/plots/<brique>/.
#
#  --matrice ajoute, pour CHAQUE brique de digest et CHAQUE brique de chiffrement,
#  une exécution supplémentaire dont les résultats vont dans
#  OEM/resultats/{csv,plots}/<digest>/<digest>-<chiffrement>/. C'est la matrice
#  "3 digest × 3 chiffrement" : au Stage 1 chaque brique se mesure seule, mais la
#  matrice est déjà prête pour le Stage 2 (latence de bout en bout).
#
#  Ensuite, le script compare les briques entre elles dans Reports/comparaison_globale/ :
#     - les 3 chiffrements entre eux (même machine, même script : comparaison équitable)
#     - le coût de chaque digest par rapport à chaque chiffrement, côté OEM et côté véhicule
# =============================================================================

import argparse
import subprocess
import sys
from pathlib import Path

from config import DOSSIER_REPORTS, dossier_csv, dossier_plots

RACINE = Path(__file__).resolve().parent

# briques de CHIFFREMENT (Stage 1 : chacune se mesure seule)
BRIQUES_CHIFFREMENT = [
    ("AES-128-GCM", "OEM/Chiffrement/Aes128", "aes128"),
    ("AES-256-GCM", "OEM/Chiffrement/Aes256", "aes256"),
    ("ChaCha20-Poly1305", "OEM/Chiffrement/Chacha20Poly1305", "chacha20"),
]

# briques de DIGEST (Stage 1 : chacune se mesure seule, sur les chunks chiffrés
# par la brique de référence ; la taille des chunks chiffrés est la même quel que
# soit le chiffrement, le digest se mesure donc dans les mêmes conditions)
BRIQUES_DIGEST = [
    ("Merkle tree SHA-256", "OEM/Hash/MerkleTree", "merkle"),
    ("Chaîne de hachage SHA-256", "OEM/Hash/ChaineHash", "chaine"),
    ("Liste plate de hachages SHA-256", "OEM/Hash/FlatHashList", "flat"),
]

# brique de SIGNATURE de manifeste (Stage 1 : Ed25519, payload ChaCha20-Poly1305)
BRIQUES_SIGNATURE = [
    ("Ed25519", "OEM/Signature/Ed25519", "ed25519"),
]

CHIFFREMENT_REFERENCE = "aes128"      # chiffrage de référence pour la mesure des digests

# colonnes de résultat propres à chaque brique de digest
COLONNES_DIGEST = {
    "merkle": {"construction": "arbre_ms_median", "verif": "verif_ms_median",
               "mem": "mem_arbre_KB", "label": "arbre"},
    "chaine": {"construction": "chaine_ms_median", "verif": "verif_ms_median",
               "mem": "mem_chaine_KB", "label": "chaîne"},
    "flat":   {"construction": "liste_ms_median", "verif": "verif_ms_median",
               "mem": "mem_liste_KB", "label": "liste"},
}


def _lancer(dossier, args):
    r = subprocess.run([sys.executable, "automatisation.py"] + args, cwd=RACINE / dossier)
    if r.returncode != 0:
        sys.exit(f"ARRÊT : {dossier}/automatisation.py a échoué (code {r.returncode}).")


def lancer(n, quick, matrice):
    """Lance chaque brique avec le même N. Renvoie la liste des résultats de digest produits."""
    base = ["--n", str(n)] + (["--quick"] if quick else [])
    for nom, dossier, _ in BRIQUES_CHIFFREMENT:
        print("\n" + "#" * 78 + f"\n#  {nom}  ({dossier}/automatisation.py, N = {n})\n" + "#" * 78, flush=True)
        _lancer(dossier, base)

    combos = []                      # (nom, dossier, cle_digest, sous_dossier_resultats)
    for nom, dossier, cle in BRIQUES_DIGEST:
        print("\n" + "#" * 78 + f"\n#  {nom}  ({dossier}/automatisation.py, N = {n})\n" + "#" * 78, flush=True)
        _lancer(dossier, base + ["--chiffrement", CHIFFREMENT_REFERENCE])
        combos.append((nom, dossier, cle, None))

    # Stage 1 : manifest signature Ed25519 (payload ChaCha20-Poly1305)
    for nom, dossier, _ in BRIQUES_SIGNATURE:
        print("\n" + "#" * 78 + f"\n#  Manifest signature {nom}  "
              f"({dossier}/automatisation.py, N = {n})\n" + "#" * 78, flush=True)
        _lancer(dossier, ["--n", str(n)])

    if matrice:
        for nom, dossier, cle in BRIQUES_DIGEST:
            brique = Path(dossier).name
            for libelle, _dossier_chiff, nom_chiff in BRIQUES_CHIFFREMENT:
                if nom_chiff == CHIFFREMENT_REFERENCE:
                    continue        # déjà fait ci-dessus
                sous = f"{cle}-{nom_chiff}"
                print("\n" + "#" * 78 + f"\n#  {nom} × {libelle}  ({dossier}, N = {n})\n" + "#" * 78, flush=True)
                _lancer(dossier, base + ["--chiffrement", nom_chiff,
                                         "--out", str(dossier_csv(brique, sous)),
                                         "--plots", str(dossier_plots(brique, sous))])
                combos.append((f"{nom} × {libelle}", dossier, cle, sous))
    return combos


def comparaison_globale(combos):
    import pandas as pd
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    out = DOSSIER_REPORTS / "comparaison_globale"; out.mkdir(parents=True, exist_ok=True)
    cle = ["package_MB", "chunk_KB"]

    # ---- 1. les briques de chiffrement entre elles -------------------------------
    cif = {}
    for libelle, dossier, nom in BRIQUES_CHIFFREMENT:
        f = dossier_csv(Path(dossier).name) / "resume.csv"
        if f.exists():
            cif[nom] = (libelle, pd.read_csv(f))
    if len(cif) < 1:
        sys.exit("ARRÊT : aucun résultat de chiffrement à comparer.")

    t = None
    for nom, (libelle, d) in cif.items():
        cols = d[cle + ["enc_ms_median", "dec_ms_median"]].rename(
            columns={"enc_ms_median": f"enc_{nom}", "dec_ms_median": f"dec_{nom}"})
        t = cols if t is None else t.merge(cols, on=cle)

    noms = [n for n in cif]
    ref = noms[0]
    txt = ["COMPARAISON GLOBALE DES BRIQUES DE CHIFFREMENT (même machine, même N)", ""]
    for nom in noms:
        if nom != ref:
            t[f"{nom}_sur_{ref}_chiffr"] = t[f"enc_{nom}"] / t[f"enc_{ref}"]
            t[f"{nom}_sur_{ref}_dechiffr"] = t[f"dec_{nom}"] / t[f"dec_{ref}"]
    t.round(3).to_csv(out / "comparaison_chiffrement.csv", index=False)
    for nom in noms:
        if nom != ref:
            txt.append(f"{cif[nom][0]} / {cif[ref][0]}, chiffrement   : "
                       f"x{t[f'{nom}_sur_{ref}_chiffr'].median():.2f} (médiane des combinaisons)")
            txt.append(f"{cif[nom][0]} / {cif[ref][0]}, déchiffrement : "
                       f"x{t[f'{nom}_sur_{ref}_dechiffr'].median():.2f}")

    # ---- 2. le coût de chaque digest par rapport à chaque chiffrement -------------
    dig = {}
    for nom, dossier, cle_digest, sous in combos:
        f = dossier_csv(Path(dossier).name, sous) / "resume.csv"
        if not f.exists():
            continue
        d = pd.read_csv(f)
        c = COLONNES_DIGEST[cle_digest]
        pre = f"{cle_digest}_{sous or 'stage1'}"
        dig[pre] = (nom, d, c, sous)

    if dig:
        txt.append("")
        txt.append("COÛT DU DIGEST PAR RAPPORT AU CHIFFREMENT")
        for pre, (nom, d, c, sous) in dig.items():
            d2 = d[cle + [c["construction"], c["verif"]]].rename(
                columns={c["construction"]: f"constr_{pre}", c["verif"]: f"verif_{pre}"})
            t = t.merge(d2, on=cle)
            for nom_c in noms:
                t[f"{pre}_sur_{nom_c}_oem"] = t[f"constr_{pre}"] / t[f"enc_{nom_c}"]
                t[f"{pre}_sur_{nom_c}_tcu"] = t[f"verif_{pre}"] / t[f"dec_{nom_c}"]
            txt.append(f"  {nom:<42} construction / chiffrement {ref.upper()}, OEM : "
                       f"x{t[f'{pre}_sur_{ref}_oem'].median():.3f}")
            txt.append(f"  {'':<42} vérification  / déchiffrement {ref.upper()}, TCU : "
                       f"x{t[f'{pre}_sur_{ref}_tcu'].median():.3f}")
        t.round(3).to_csv(out / "comparaison_digest.csv", index=False)

    (out / "synthese_globale.txt").write_text("\n".join(txt) + "\n", encoding="utf-8")
    print("\n" + "\n".join(txt))

    # ---- 3. graphique : débit des briques, plus gros paquet mesuré ----------------
    pmax = t.package_MB.max()
    d = t[t.package_MB == pmax].sort_values("chunk_KB")
    mbps = lambda ms: pmax / (ms / 1000)
    couleurs = {"aes128": "#2a78d6", "aes256": "#174f96", "chacha20": "#1baf7a",
                "merkle": "#eb6834", "chaine": "#eda100", "flat": "#8e44ad"}
    plt.rcParams.update({"axes.spines.top": False, "axes.spines.right": False, "axes.grid": True,
                         "grid.color": "#e4e3df", "lines.linewidth": 2, "legend.frameon": False})
    fig, axes = plt.subplots(1, 2, figsize=(11, 4), sharey=True)
    panels = [
        (axes[0], [(f"enc_{n}", f"{cif[n][0]} chiffrement", couleurs[n]) for n in noms]
                  + [(f"constr_{p}", f"{nom} : construction", couleurs.get(p.split('_')[0], "#eb6834"))
                     for p, (nom, _d, _c, _s) in dig.items()], "Côté OEM"),
        (axes[1], [(f"dec_{n}", f"{cif[n][0]} déchiffrement", couleurs[n]) for n in noms]
                  + [(f"verif_{p}", f"{nom} : vérification", couleurs.get(p.split('_')[0], "#eda100"))
                     for p, (nom, _d, _c, _s) in dig.items()], "Côté véhicule (TCU)"),
    ]
    for ax, cols, titre in panels:
        for col, legende, c in cols:
            if col in d:
                ax.plot(d.chunk_KB, mbps(d[col]), marker="o", color=c, label=legende)
        ax.set_xscale("log", base=2); ax.set_xticks(list(d.chunk_KB))
        ax.set_xticklabels([f"{x} KB" for x in d.chunk_KB]); ax.minorticks_off()
        ax.set_title(f"{titre} — paquet {pmax} MB"); ax.set_xlabel("Taille de chunk")
        ax.legend(fontsize=7)
    toutes = [c for c in d.columns if c.startswith(("enc_", "dec_", "constr_", "verif_"))
              and d[c].notna().any()]
    if toutes:                       # échelle calculée sur le paquet AFFICHÉ (d), pas sur tous (t)
        axes[0].set_ylim(0, mbps(d[toutes].min().min()) * 1.08)
    axes[0].set_ylabel("Débit (MB/s)")
    fig.tight_layout(); fig.savefig(out / "debit_des_briques.png", dpi=130, bbox_inches="tight")
    plt.close(fig)
    print(f"\nComparaison globale dans : {out}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, help="nombre d'exécutions par combinaison (demandé si absent)")
    ap.add_argument("--quick", action="store_true", help="seulement les paquets de 1 et 4 MB")
    ap.add_argument("--matrice", action="store_true",
                    help="en plus du Stage 1, toutes les combinaisons digest × chiffrement")
    a = ap.parse_args()
    n = a.n
    while not n or n < 1:
        try:
            n = int(input("Nombre d'exécutions N par combinaison (ex. 10, 100) : "))
        except ValueError:
            n = 0
    combos = lancer(n, a.quick, a.matrice)
    comparaison_globale(combos)
