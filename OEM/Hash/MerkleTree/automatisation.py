#!/usr/bin/env python3
# =============================================================================
#  SCRIPT D'AUTOMATISATION — Stage 1 : Update digest, Merkle tree SHA-256
# =============================================================================
#
#  Prérequis :  pip install cryptography pandas matplotlib
#               construction_merkle.py dans OEM/Hash/MerkleTree/ (ce dossier),
#               verification_merkle.py dans TCU/Verification_hash/MerkleTree/,
#               config.py à la racine du projet (Projet_OTA/).
#  Lancer   :  python automatisation.py --n 100           (N = 100 exécutions par combinaison)
#              python automatisation.py --n 100 --chiffrement aes256
#              python automatisation.py --n 100 --chiffrement chacha20
#              python automatisation.py                   (le script demande N au clavier)
#              python automatisation.py --n 10 --quick    (test rapide : paquets de 1 et 4 MB)
#
#  CE QUE FAIT CE SCRIPT (entrées = document de la prof)
#  ------------------------------------------------------
#    Entrées : chunk size   ∈ {4, 16, 64, 256 KB}
#              package size ∈ {1, 4, 16, 64 MB}        -> 16 combinaisons
#              hash         = SHA-256 (fixe)
#
#    ÉTAPE 1 — Exécution + vérification : pour chaque combinaison, construit l'arbre,
#              vérifie tous les chunks, et vérifie que les attaques sont détectées (PASS / FAIL).
#    ÉTAPE 2 — Exécution N fois (N choisi par l'utilisateur) ; à chaque exécution :
#                OEM : construction de l'arbre, calcul de la racine seule, génération des preuves
#                TCU : vérification de tous les chunks
#              mesures : temps, temps CPU, mémoire, débit, tailles (racine, preuves, arbre).
#    ÉTAPE 3 — Comparaison des résultats entre combinaisons.
#    ÉTAPE 4 — Graphiques de performance (matplotlib).
#
#  LIEN AVEC LE CHIFFREMENT : comme dans le protocole, l'arbre est construit sur les chunks
#  CHIFFRÉS. Pour chaque combinaison, le paquet est d'abord chiffré (hors chrono) avec la brique
#  choisie par --chiffrement (OEM/Chiffrement/Aes128/, Aes256/ ou Chacha20Poly1305/) ; chaque chunk chiffré
#  fait donc chunk size + 16 octets de tag.
#
#  RÉSULTATS (OEM/resultats/csv/<Algo>/ + OEM/resultats/plots/<Algo>/)
#    verification.csv, mesures_brutes.csv (16 x N lignes), resume.csv, comparaison.csv,
#    synthese.txt, graphiques/*.png, machine.txt
# =============================================================================

import argparse
import gc
import os
import platform
import sys
import time
import tracemalloc
from pathlib import Path

import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

# Arborescence du projet :
#   OEM/Hash/<Digest>/automatisation.py               <- ce script + construction_*.py
#   TCU/Verification_hash/<Digest>/verification_*.py  <- la vérification (TCU)
#   Projet_OTA/config.py                              <- configuration commune
RACINE = Path(__file__).resolve().parents[3]      # Projet_OTA/
BRIQUE = Path(__file__).resolve().parent.name     # MerkleTree, ChaineHash
sys.path.insert(0, str(RACINE))
sys.path.insert(0, str(Path(__file__).resolve().parent))                # construction_*.py (OEM)
sys.path.insert(0, str(RACINE / "TCU" / "Verification_hash" / BRIQUE))  # verification_*.py (TCU)
try:
    from config import (KB, MB, CHUNK_SIZES, PACKAGE_SIZES, CAMPAIGN_ID, VERSION,
                       BRIQUES_CHIFFREMENT, charger_chiffrement,
                       dossier_csv, dossier_plots)
except ImportError:
    sys.exit("ERREUR : config.py introuvable à la racine du projet (Projet_OTA/).")

try:
    # Fichier 1 : la construction (OEM)
    from construction_merkle import (build_tree, root_of, compute_root, all_proofs, tree_depth,
                                     HASH_LEN)
    # Fichier 2 : la vérification (TCU)
    from verification_merkle import verify_chunk, verify_package, IntegrityError
except ImportError:
    sys.exit("ERREUR : construction_merkle.py (OEM/Hash/MerkleTree/) ou verification_merkle.py "
             "(TCU/Verification_hash/MerkleTree/) introuvable.")

CHIFF = None         # module chiffrement.py de la brique choisie, chargé dans le programme principal


def chunks_chiffres(paquet: bytes, chunk_size: int) -> list:
    """Chiffre le paquet avec la brique de chiffrement du projet et renvoie la liste des chunks
    CHIFFRÉS (ce que l'OEM donne au Merkle tree).
    Non chronométré : seul le Merkle tree est mesuré ici."""
    _, chunks = CHIFF.encrypt_package(CHIFF.generate_cek(), paquet, chunk_size, CAMPAIGN_ID, VERSION)
    return chunks


def ligne(titre):
    print("\n" + "=" * 78 + f"\n  {titre}\n" + "=" * 78, flush=True)


# =============================================================================
#  ÉTAPE 1 — EXÉCUTION + VÉRIFICATION DES RÉSULTATS
# =============================================================================
def detecte(chunks, preuves, racine, n):
    """True si verify_package rejette bien ces données."""
    try:
        verify_package(chunks, preuves, racine, n)
        return False
    except IntegrityError:
        return True


def etape1_verification(packages, chunk_sizes):
    ligne("ÉTAPE 1 — Exécution et vérification (racine correcte ? attaques détectées ?)")
    lignes = []
    for p in packages:
        paquet = os.urandom(p)
        for c in chunk_sizes:
            chunks = chunks_chiffres(paquet, c)
            n = len(chunks)
            levels = build_tree(chunks)
            racine, preuves = root_of(levels), all_proofs(levels)

            racine_ok = compute_root(chunks) == racine                  # 2 méthodes, même racine
            try:
                verify_package(chunks, preuves, racine, n); tous_ok = True
            except IntegrityError:
                tous_ok = False
            k = n // 2
            modif = list(chunks); b = bytearray(modif[k]); b[0] ^= 1; modif[k] = bytes(b)
            a_modif = detecte(modif, preuves, racine, n)
            a_permut = n < 2 or detecte([chunks[1], chunks[0]] + chunks[2:], preuves, racine, n)
            a_suppr = detecte(chunks[:-1], preuves[:-1], racine, n)
            a_racine = detecte(chunks, preuves, os.urandom(HASH_LEN), n)

            ok = all([racine_ok, tous_ok, a_modif, a_permut, a_suppr, a_racine])
            lignes.append({"package_MB": p // MB, "chunk_KB": c // KB, "n_chunks": n,
                           "racine_identique_2_methodes": racine_ok, "chunks_valides_acceptes": tous_ok,
                           "modification_detectee": a_modif, "permutation_detectee": a_permut,
                           "suppression_detectee": a_suppr, "fausse_racine_detectee": a_racine,
                           "resultat": "PASS" if ok else "FAIL"})
            print(f"  paquet {p // MB:>3} MB | chunk {c // KB:>4} KB | {n:>6} chunks | racine={racine_ok} "
                  f"valides={tous_ok} modif={a_modif} permut={a_permut} suppr={a_suppr} "
                  f"fausse_racine={a_racine} -> {'PASS' if ok else 'FAIL'}", flush=True)
            del chunks, levels, preuves, modif
        del paquet
    df = pd.DataFrame(lignes)
    print(f"\n  Bilan : {(df.resultat == 'PASS').sum()}/{len(df)} combinaisons PASS")
    return df


# =============================================================================
#  ÉTAPE 2 — EXÉCUTION N FOIS + MESURE DES PERFORMANCES
# =============================================================================
#  Temps réel : perf_counter() -> une valeur par exécution.
#  Temps CPU  : process_time(). Sous Windows il avance par pas de 15,6 ms : une valeur isolée
#               est imprécise, la MOYENNE sur N exécutions est fiable si N est assez grand.

def pic_memoire(f):
    gc.collect(); tracemalloc.start()
    r = f()
    pic = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return r, pic


def chrono(f):
    c0, t0 = time.process_time(), time.perf_counter()
    r = f()
    t1, c1 = time.perf_counter(), time.process_time()
    return r, t1 - t0, c1 - c0


def etape2_performances(packages, chunk_sizes, n_exec):
    ligne(f"ÉTAPE 2 — Exécution de chaque combinaison N = {n_exec} fois (construction + vérification)")
    lignes, cpu_imprecis = [], False
    for p in packages:
        paquet = os.urandom(p)
        for c in chunk_sizes:
            chunks = chunks_chiffres(paquet, c)
            n = len(chunks)

            # --- mémoire (1 passe dédiée) ---
            levels, m_arbre = pic_memoire(lambda: build_tree(chunks))       # arbre complet (OEM)
            _, m_racine = pic_memoire(lambda: compute_root(chunks))          # racine seule, en flux
            racine, preuves = root_of(levels), all_proofs(levels)
            _, m_verif = pic_memoire(lambda: verify_chunk(chunks[0], 0, n, preuves[0], racine))  # 1 chunk (TCU)
            noeuds = sum(map(len, levels))
            taille_preuves = sum(len(pr) for pr in preuves) * HASH_LEN
            del levels, preuves
            # --- 1 exécution d'échauffement ---
            lv = build_tree(chunks); verify_package(chunks, all_proofs(lv), root_of(lv), n); del lv

            # --- N exécutions mesurées ---
            gc.collect(); gc.disable()
            for i in range(1, n_exec + 1):
                levels, t_arbre, cpu_arbre = chrono(lambda: build_tree(chunks))          # OEM : arbre
                racine = root_of(levels)
                r2, t_racine, cpu_racine = chrono(lambda: compute_root(chunks))          # OEM : racine seule
                preuves, t_preuves, _ = chrono(lambda: all_proofs(levels))               # OEM : preuves
                _, t_verif, cpu_verif = chrono(lambda: verify_package(chunks, preuves, racine, n))  # TCU
                lignes.append({
                    "package_MB": p // MB, "chunk_KB": c // KB, "execution": i, "n_chunks": n,
                    "arbre_ms": t_arbre * 1e3, "racine_ms": t_racine * 1e3,
                    "preuves_ms": t_preuves * 1e3, "verif_ms": t_verif * 1e3,
                    "arbre_cpu_ms": cpu_arbre * 1e3, "racine_cpu_ms": cpu_racine * 1e3,
                    "verif_cpu_ms": cpu_verif * 1e3,
                    "arbre_MBps": p / MB / t_arbre, "verif_MBps": p / MB / t_verif,
                    "verif_us_par_chunk": t_verif * 1e6 / n,
                    "racine_identique": r2 == racine,
                    "mem_arbre_KB": m_arbre / KB, "mem_racine_KB": m_racine / KB,
                    "mem_verif_chunk_KB": m_verif / KB,
                    "racine_octets": HASH_LEN, "profondeur": tree_depth(n),
                    "preuve_max_octets": tree_depth(n) * HASH_LEN,
                    "preuves_total_octets": taille_preuves,
                    "preuves_overhead_pct": 100 * taille_preuves / p,
                    "arbre_octets": noeuds * HASH_LEN})
                del levels, preuves
                if i % 10 == 0:
                    gc.collect()
            gc.enable()

            d = pd.DataFrame(lignes[-n_exec:])
            if d.arbre_cpu_ms.sum() < 500:
                cpu_imprecis = True
            print(f"  paquet {p // MB:>3} MB | chunk {c // KB:>4} KB | {n:>6} chunks | "
                  f"arbre {d.arbre_ms.median():7.2f} ms ({d.arbre_MBps.median():5.0f} MB/s) | "
                  f"racine {d.racine_ms.median():7.2f} ms | vérif {d.verif_ms.median():7.2f} ms "
                  f"({d.verif_us_par_chunk.median():5.1f} µs/chunk) | preuve {d.preuve_max_octets.iloc[0]} o",
                  flush=True)
            del chunks
        del paquet
    if cpu_imprecis:
        print("\n  Remarque : pour certaines combinaisons, le temps CPU cumulé est < 0,5 s ;\n"
              "  sous Windows sa moyenne est alors approximative. Augmente N pour plus de précision.")
    brut = pd.DataFrame(lignes)
    if not brut.racine_identique.all():
        sys.exit("ARRÊT : les deux méthodes de calcul de la racine ont donné des résultats différents.")
    return brut


def resumer(brut):
    temps = ["arbre_ms", "racine_ms", "preuves_ms", "verif_ms", "arbre_MBps", "verif_MBps",
             "verif_us_par_chunk"]
    cpu = ["arbre_cpu_ms", "racine_cpu_ms", "verif_cpu_ms"]
    g = brut.groupby(["package_MB", "chunk_KB"])
    res = g[temps].agg(["mean", "std", "median"])
    res.columns = [f"{m}_{s}" for m, s in res.columns]
    res = res.join(g[cpu].mean().add_suffix("_mean"))
    fixes = g[["n_chunks", "profondeur", "racine_octets", "preuve_max_octets", "preuves_total_octets",
               "preuves_overhead_pct", "arbre_octets", "mem_arbre_KB", "mem_racine_KB",
               "mem_verif_chunk_KB"]].first()
    return res.join(fixes).reset_index()


# =============================================================================
#  ÉTAPE 3 — COMPARAISON DES RÉSULTATS
# =============================================================================
def etape3_comparaison(s):
    ligne("ÉTAPE 3 — Comparaison des résultats")
    s = s.copy()
    ref = s[s.chunk_KB == min(s.chunk_KB)].set_index("package_MB")["arbre_ms_median"]
    s["gain_vs_4KB"] = s.apply(lambda r: ref[r.package_MB] / r.arbre_ms_median, axis=1)
    best = s.groupby("package_MB")["arbre_MBps_median"].transform("max")
    s["pct_du_max"] = 100 * s.arbre_MBps_median / best
    s["ratio_verif_sur_arbre"] = s.verif_ms_median / s.arbre_ms_median
    s["ratio_cpu_sur_reel"] = s.arbre_cpu_ms_mean / s.arbre_ms_median
    comp = s[["package_MB", "chunk_KB", "n_chunks", "profondeur", "arbre_ms_median", "racine_ms_median",
              "verif_ms_median", "arbre_MBps_median", "gain_vs_4KB", "pct_du_max",
              "ratio_verif_sur_arbre", "ratio_cpu_sur_reel", "preuve_max_octets",
              "preuves_overhead_pct", "mem_arbre_KB", "mem_racine_KB"]].round(3)

    vite = s.loc[s.arbre_MBps_median.idxmax()]
    lent = s.loc[s.arbre_MBps_median.idxmin()]
    pmin = int(min(s.package_MB)); p1 = s[s.package_MB == pmin].set_index("chunk_KB")
    pmax = int(max(s.package_MB)); pM = s[s.package_MB == pmax].set_index("chunk_KB")
    txt = [
        f"SYNTHÈSE — Merkle tree SHA-256 (sur chunks chiffrés {CHIFF.NOM_ALGO}), Stage 1",
        "",
        f"Construction la plus rapide : paquet {int(vite.package_MB)} MB, chunk {int(vite.chunk_KB)} KB "
        f"-> {vite.arbre_MBps_median:.0f} MB/s",
        f"Construction la plus lente  : paquet {int(lent.package_MB)} MB, chunk {int(lent.chunk_KB)} KB "
        f"-> {lent.arbre_MBps_median:.0f} MB/s",
        "",
        f"Paquet de {pmin} MB, selon la taille de chunk :",
    ] + [f"  {int(c):>4} KB : {int(r.n_chunks):>6} chunks | arbre {r.arbre_MBps_median:6.0f} MB/s "
         f"({r.pct_du_max:5.1f} % du max) | vérif {r.verif_us_par_chunk_median:6.1f} µs/chunk | "
         f"preuve {int(r.preuve_max_octets):>4} o | preuves {r.preuves_overhead_pct:.3f} % du paquet"
         for c, r in p1.iterrows()] + [
        "",
        f"Paquet de {pmax} MB : mémoire arbre complet {pM.mem_arbre_KB.max():.0f} KB (chunks de 4 KB) "
        f"vs racine seule {pM.mem_racine_KB.max():.1f} KB",
        f"Vérification TCU / construction OEM (médiane) : x{s.ratio_verif_sur_arbre.median():.2f}",
        f"Temps CPU / temps réel (médiane)               : x{s.ratio_cpu_sur_reel.median():.2f}",
        f"Racine dans le manifeste : toujours {HASH_LEN} octets",
    ]
    print("\n".join("  " + t for t in txt))
    return comp, "\n".join(txt) + "\n"


# =============================================================================
#  ÉTAPE 4 — GRAPHIQUES
# =============================================================================
BLEUS = ["#9ec5f4", "#5a9ce8", "#2a78d6", "#174f96"]      # tailles de paquet
COUL = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100"]       # tailles de chunk / séries
plt.rcParams.update({"axes.spines.top": False, "axes.spines.right": False, "axes.grid": True,
                     "grid.color": "#e4e3df", "lines.linewidth": 2, "figure.dpi": 130,
                     "savefig.bbox": "tight", "legend.frameon": False})


def axe_log2(ax, v, u):
    ax.set_xscale("log", base=2); ax.set_xticks(v)
    ax.set_xticklabels([f"{x} {u}" for x in v]); ax.minorticks_off()


def etape4_graphiques(s, comp, dossier):
    ligne("ÉTAPE 4 — Génération des graphiques")
    dossier.mkdir(parents=True, exist_ok=True)
    ch, pk = sorted(s.chunk_KB.unique()), sorted(s.package_MB.unique())

    # 1. Temps vs taille du paquet : construction de l'arbre, racine seule, vérification
    fig, axes = plt.subplots(1, 3, figsize=(15, 4), sharey=True)
    for ax, col, t in zip(axes, ["arbre_ms_median", "racine_ms_median", "verif_ms_median"],
                          ["Construction de l'arbre (OEM)", "Calcul de la racine seule (OEM)",
                           "Vérification de tous les chunks (TCU)"]):
        for i, (c, d) in enumerate(s.groupby("chunk_KB")):
            ax.plot(d.package_MB, d[col], marker="o", color=COUL[i % 4], label=f"{c} KB")
        axe_log2(ax, pk, "MB"); ax.set_yscale("log"); ax.set_title(t); ax.set_xlabel("Taille du paquet")
    axes[0].set_ylabel("Temps (ms, échelle log)"); axes[2].legend(title="Chunk")
    fig.tight_layout(); fig.savefig(dossier / "1_temps.png"); plt.close(fig)

    # 2. Débit vs taille de chunk
    fig, axes = plt.subplots(1, 2, figsize=(11, 4), sharey=True)
    for ax, col, t in zip(axes, ["arbre_MBps_median", "verif_MBps_median"],
                          ["Construction de l'arbre — débit", "Vérification — débit"]):
        for i, (p, d) in enumerate(s.groupby("package_MB")):
            ax.plot(d.chunk_KB, d[col], marker="o", color=BLEUS[i % 4], label=f"{p} MB")
        axe_log2(ax, ch, "KB"); ax.set_ylim(bottom=0); ax.set_title(t); ax.set_xlabel("Taille de chunk")
    axes[0].set_ylabel("Débit (MB/s)"); axes[1].legend(title="Paquet")
    fig.savefig(dossier / "2_debit.png"); plt.close(fig)

    # 3. Temps réel vs CPU (plus gros paquet)
    g = s[s.package_MB == max(pk)]
    fig, ax = plt.subplots(figsize=(8, 4)); x = range(len(g)); w = 0.14
    series = [("arbre_ms_median", "Arbre réel"), ("arbre_cpu_ms_mean", "Arbre CPU"),
              ("racine_ms_median", "Racine réel"), ("racine_cpu_ms_mean", "Racine CPU"),
              ("verif_ms_median", "Vérif. réel"), ("verif_cpu_ms_mean", "Vérif. CPU")]
    cols = ["#2a78d6", "#9ec5f4", "#eb6834", "#f5b89a", "#1baf7a", "#93dcc0"]
    for i, (col, nom) in enumerate(series):
        ax.bar([k + (i - 2.5) * w for k in x], g[col], w * 0.9, color=cols[i], label=nom)
    ax.set_xticks(list(x)); ax.set_xticklabels([f"{c} KB" for c in g.chunk_KB])
    ax.set_ylabel("ms"); ax.set_title(f"Temps réel vs CPU — paquet {max(pk)} MB"); ax.legend(ncol=3, fontsize=8)
    fig.savefig(dossier / "3_cpu.png"); plt.close(fig)

    # 4. Tailles et mémoire
    fig, axes = plt.subplots(1, 3, figsize=(15, 4))
    for i, (p, d) in enumerate(s.groupby("package_MB")):
        axes[0].plot(d.chunk_KB, d.preuve_max_octets, marker="o", color=BLEUS[i % 4], label=f"{p} MB")
        axes[1].plot(d.chunk_KB, d.preuves_overhead_pct, marker="o", color=BLEUS[i % 4], label=f"{p} MB")
        axes[2].plot(d.chunk_KB, d.mem_arbre_KB, marker="o", color=BLEUS[i % 4], label=f"{p} MB arbre")
    d = s[s.package_MB == max(pk)]
    axes[2].plot(d.chunk_KB, d.mem_racine_KB, marker="s", ls="--", color=COUL[1], label="racine seule")
    axe_log2(axes[0], ch, "KB"); axes[0].set_ylim(bottom=0)
    axes[0].set_title("Taille d'une preuve (par chunk)"); axes[0].set_ylabel("octets")
    axe_log2(axes[1], ch, "KB"); axes[1].set_yscale("log")
    axes[1].set_title("Total des preuves diffusées"); axes[1].set_ylabel("% de la taille du paquet")
    axe_log2(axes[2], ch, "KB"); axes[2].set_yscale("log")
    axes[2].set_title("Mémoire : arbre complet vs racine seule"); axes[2].set_ylabel("Pic (KB)")
    for a in axes: a.set_xlabel("Taille de chunk")
    axes[0].legend(title="Paquet", fontsize=8); axes[2].legend(fontsize=7)
    fig.tight_layout(); fig.savefig(dossier / "4_tailles_memoire.png"); plt.close(fig)

    # 5. Comparaison : carte des combinaisons + gain vs 4 KB
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.2))
    piv = s.pivot(index="package_MB", columns="chunk_KB", values="arbre_MBps_median")
    im = axes[0].imshow(piv.values, cmap="Blues", aspect="auto")
    axes[0].set_xticks(range(len(piv.columns))); axes[0].set_xticklabels([f"{c} KB" for c in piv.columns])
    axes[0].set_yticks(range(len(piv.index))); axes[0].set_yticklabels([f"{p} MB" for p in piv.index])
    axes[0].grid(False); vmax = piv.values.max()
    for i in range(piv.shape[0]):
        for j in range(piv.shape[1]):
            v = piv.values[i, j]
            axes[0].text(j, i, f"{v:.0f}", ha="center", va="center", fontsize=9,
                         color="white" if v > 0.55 * vmax else "#0b0b0b")
    axes[0].set_xlabel("Taille de chunk"); axes[0].set_ylabel("Taille du paquet")
    axes[0].set_title(f"Débit de construction des {len(s)} combinaisons (MB/s)")
    fig.colorbar(im, ax=axes[0], fraction=0.046, pad=0.04)
    npk = comp.package_MB.nunique(); w = 0.8 / npk
    for i, (p, d2) in enumerate(comp.groupby("package_MB")):
        axes[1].bar([k + (i - (npk - 1) / 2) * w for k in range(len(d2))], d2.gain_vs_4KB, w * 0.9,
                    color=BLEUS[i % 4], label=f"{p} MB")
    axes[1].axhline(1, color="#52514e", lw=1)
    axes[1].set_xticks(range(len(ch))); axes[1].set_xticklabels([f"{c} KB" for c in ch])
    axes[1].set_ylabel("Fois plus rapide que 4 KB"); axes[1].set_xlabel("Taille de chunk")
    axes[1].set_title("Construction : gain par rapport aux chunks de 4 KB"); axes[1].legend(title="Paquet")
    fig.tight_layout(); fig.savefig(dossier / "5_comparaison.png"); plt.close(fig)

    for f in sorted(dossier.glob("*.png")):
        print(f"  {f}")


# =============================================================================
#  PROGRAMME PRINCIPAL
# =============================================================================
if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, help="nombre d'exécutions par combinaison (demandé si absent)")
    ap.add_argument("--quick", action="store_true", help="seulement les paquets de 1 et 4 MB")
    ap.add_argument("--chiffrement", choices=sorted(BRIQUES_CHIFFREMENT), default="aes128",
                    help="brique de chiffrement qui produit les chunks chiffrés (défaut : aes128)")
    ap.add_argument("--aes", type=int, choices=[128, 256],
                    help="ancien nom : équivaut à --chiffrement aes128 / aes256")
    ap.add_argument("--out", help="dossier des CSV (défaut : OEM/resultats/csv/<brique>)")
    ap.add_argument("--plots", help="dossier des graphiques (défaut : OEM/resultats/plots/<brique>)")
    a = ap.parse_args()
    nom_chiff = f"aes{a.aes}" if a.aes else a.chiffrement
    CHIFF, _ = charger_chiffrement(nom_chiff)
    print(f"Merkle tree SHA-256 construit sur les chunks chiffrés par {CHIFF.NOM_ALGO}")
    packages = PACKAGE_SIZES[:2] if a.quick else PACKAGE_SIZES
    n = a.n
    while not n or n < 1:
        try:
            n = int(input("Nombre d'exécutions N par combinaison (ex. 10, 100) : "))
        except ValueError:
            n = 0
    out = Path(a.out) if a.out else dossier_csv(BRIQUE)
    plots = Path(a.plots) if a.plots else dossier_plots(BRIQUE)
    out.mkdir(parents=True, exist_ok=True)
    plots.mkdir(parents=True, exist_ok=True)

    verif = etape1_verification(packages, CHUNK_SIZES)
    verif.to_csv(out / "verification.csv", index=False)
    if (verif.resultat != "PASS").any():
        sys.exit("ARRÊT : au moins une combinaison a échoué la vérification (voir verification.csv).")

    brut = etape2_performances(packages, CHUNK_SIZES, n)
    resume = resumer(brut)
    brut.to_csv(out / "mesures_brutes.csv", index=False)
    resume.to_csv(out / "resume.csv", index=False)

    comp, synthese = etape3_comparaison(resume)
    comp.to_csv(out / "comparaison.csv", index=False)
    (out / "synthese.txt").write_text(synthese, encoding="utf-8")

    etape4_graphiques(resume, comp, plots)

    (out / "machine.txt").write_text(
        f"Merkle : SHA-256 sur chunks chiffrés {CHIFF.NOM_ALGO}\n"
        f"OS     : {platform.platform()}\n"
        f"CPU    : {platform.processor() or platform.machine()} ({os.cpu_count()} coeurs logiques)\n"
        f"Python : {sys.version.split()[0]}\n", encoding="utf-8")
    print(f"\nTerminé. Résultats dans : {out.resolve()}")
