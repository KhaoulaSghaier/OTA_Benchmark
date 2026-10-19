#!/usr/bin/env python3
# =============================================================================
#  SCRIPT D'AUTOMATISATION — Stage 1 : Payload encryption (AEAD), AES-GCM
# =============================================================================
#
#  Ce fichier est IDENTIQUE dans OEM/Chiffrement/Aes128/ et OEM/Chiffrement/Aes256/ :
#  il lit le nom de l'algorithme et la taille de clé dans le chiffrement.py du même
#  dossier, et le déchiffrement correspondant dans TCU/Dechiffrement/<Algo>/.
#
#  Prérequis :  pip install cryptography pandas matplotlib
#               chiffrement.py dans OEM/Chiffrement/<Algo>/ (ce dossier),
#               dechiffrement.py dans TCU/Dechiffrement/<Algo>/,
#               config.py à la racine du projet (Projet_OTA/).
#  Lancer   :  python automatisation.py --n 100           (N = 100 exécutions par combinaison)
#              python automatisation.py                   (le script demande N au clavier)
#              python automatisation.py --n 10 --quick    (test rapide : paquets de 1 et 4 MB)
#
#  CE QUE FAIT CE SCRIPT (entrées = config.py = document de la prof)
#  ------------------------------------------------------------------
#    Entrées : chunk size   ∈ {4, 16, 64, 256 KB}
#              package size ∈ {1, 4, 16, 64 MB}        -> 16 combinaisons
#              tag          = 16 octets (fixe)
#
#    ÉTAPE 1 — Vérification : vecteurs de test OFFICIELS de GCM (McGrew & Viega),
#              puis pour chaque combinaison : chiffré puis déchiffré == original ?
#              taille correcte ? chunk falsifié rejeté ?  (PASS / FAIL)
#    ÉTAPE 2 — Exécution N fois (N choisi par l'utilisateur) : sur chaque combinaison,
#              N chiffrements + N déchiffrements, chacun chronométré et vérifié ;
#              mesures : temps, temps CPU, mémoire, débit, taille du ciphertext.
#    ÉTAPE 3 — Comparaison des résultats entre combinaisons.
#    ÉTAPE 4 — Graphiques de performance (matplotlib).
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
#   OEM/Chiffrement/<Algo>/automatisation.py   <- ce script + chiffrement.py
#   TCU/Dechiffrement/<Algo>/dechiffrement.py  <- le déchiffrement (TCU)
#   Projet_OTA/config.py                       <- configuration commune
RACINE = Path(__file__).resolve().parents[3]      # Projet_OTA/
BRIQUE = Path(__file__).resolve().parent.name     # Aes128, Aes256, Chacha20Poly1305
sys.path.insert(0, str(RACINE))
sys.path.insert(0, str(Path(__file__).resolve().parent))                # chiffrement.py (OEM)
sys.path.insert(0, str(RACINE / "TCU" / "Dechiffrement" / BRIQUE))      # dechiffrement.py (TCU)
try:
    from config import (KB, MB, CHUNK_SIZES, PACKAGE_SIZES, CAMPAIGN_ID, VERSION,
                        dossier_csv, dossier_plots)
except ImportError:
    sys.exit("ERREUR : config.py introuvable à la racine du projet (Projet_OTA/).")

try:
    # Fichier 1 : le chiffrement (OEM)
    from chiffrement import (NOM_ALGO, KEY_BITS, generate_cek, new_header, encrypt_package,
                             encrypt_chunk, aes_gcm_chiffrer, TAG_LEN)
    # Fichier 2 : le déchiffrement (TCU)
    from dechiffrement import (decrypt_chunks, decrypt_chunk, decrypt_package, aes_gcm_dechiffrer,
                               IntegrityError)
except ImportError:
    sys.exit("ERREUR : chiffrement.py (OEM/Chiffrement/<Algo>/) ou dechiffrement.py "
             "(TCU/Dechiffrement/<Algo>/) introuvable.")
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Vecteurs de test officiels de GCM (McGrew & Viega, "The GCM mode of operation") :
# clé, nonce, clair, données associées -> chiffré et tag attendus (en hexadécimal).
_P = ("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
      "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
_A = "feedfacedeadbeeffeedfacedeadbeefabaddad2"
VECTEURS_GCM = {
    128: [
        ("cas 2 (clé nulle)", "00" * 16, "00" * 12, "00" * 16, "",
         "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf"),
        ("cas 4 (avec données associées)", "feffe9928665731c6d6a8f9467308308",
         "cafebabefacedbaddecaf888", _P, _A,
         "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
         "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
         "5bc94fbc3221a5db94fae95ae7121a47"),
    ],
    256: [
        ("cas 14 (clé nulle)", "00" * 32, "00" * 12, "00" * 16, "",
         "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919"),
        ("cas 16 (avec données associées)",
         "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
         "cafebabefacedbaddecaf888", _P, _A,
         "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
         "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
         "76fc6ece0f4e1768cddf8853bb2d551b"),
    ],
}


def ligne(titre):
    print("\n" + "=" * 78 + f"\n  {titre}\n" + "=" * 78, flush=True)


# =============================================================================
#  ÉTAPE 1 — EXÉCUTION + VÉRIFICATION DES RÉSULTATS
# =============================================================================
def verifier_vecteurs():
    """Rejoue les vecteurs officiels de GCM sur NOS fonctions de chiffrement/déchiffrement."""
    ok_tous = True
    for nom, k, n, p, a, c, t in VECTEURS_GCM[KEY_BITS]:
        k, n, p, a = (bytes.fromhex(x) for x in (k, n, p, a))
        attendu = bytes.fromhex(c + t)
        chiffr_ok = aes_gcm_chiffrer(k, n, p, a) == attendu
        try:
            dechiffr_ok = aes_gcm_dechiffrer(k, n, attendu, a) == p
        except IntegrityError:
            dechiffr_ok = False
        ok_tous &= chiffr_ok and dechiffr_ok
        print(f"  Vecteur officiel GCM {nom:<32} chiffrement={'OK' if chiffr_ok else 'ÉCHEC'} "
              f"déchiffrement={'OK' if dechiffr_ok else 'ÉCHEC'}")
    return ok_tous


def etape1_verification(packages, chunks):
    """Vecteurs officiels, puis pour chaque combinaison : chiffrer, déchiffrer, comparer à
    l'original, vérifier la taille, et vérifier qu'un chunk modifié est bien rejeté."""
    ligne(f"ÉTAPE 1 — Vérification de {NOM_ALGO} (vecteurs officiels + aller-retour)")
    if not verifier_vecteurs():
        sys.exit("ARRÊT : les vecteurs de test officiels de GCM ne sont pas reproduits.")
    print()
    lignes = []
    for p in packages:
        firmware = os.urandom(p)
        for c in chunks:
            cek = generate_cek()
            h, ct = encrypt_package(cek, firmware, c, CAMPAIGN_ID, VERSION)       # chiffrement
            clair = decrypt_package(cek, h, ct)                                    # déchiffrement

            identique = clair == firmware                                          # comparaison
            taille_ok = sum(map(len, ct)) == p + h.n_chunks * TAG_LEN
            modif = list(ct); b = bytearray(modif[h.n_chunks // 2]); b[0] ^= 1
            modif[h.n_chunks // 2] = bytes(b)
            try:
                decrypt_package(cek, h, modif); falsif_rejetee = False
            except IntegrityError:
                falsif_rejetee = True

            ok = identique and taille_ok and falsif_rejetee
            lignes.append({"package_MB": p // MB, "chunk_KB": c // KB, "n_chunks": h.n_chunks,
                           "dechiffre_identique": identique, "taille_attendue": taille_ok,
                           "falsification_rejetee": falsif_rejetee,
                           "resultat": "PASS" if ok else "FAIL"})
            print(f"  paquet {p // MB:>3} MB | chunk {c // KB:>4} KB | {h.n_chunks:>6} chunks | "
                  f"identique={identique} taille={taille_ok} falsif.rejetée={falsif_rejetee} "
                  f"-> {'PASS' if ok else 'FAIL'}", flush=True)
        del firmware
    df = pd.DataFrame(lignes)
    print(f"\n  Bilan : {(df.resultat == 'PASS').sum()}/{len(df)} combinaisons PASS")
    return df


# =============================================================================
#  ÉTAPE 2 — EXÉCUTION N FOIS + MESURE DES PERFORMANCES
# =============================================================================
#  Pour chaque combinaison, on exécute N fois : 1 chiffrement + 1 déchiffrement.
#  À chaque exécution : nouvelle clé (CEK), chronométrage séparé du chiffrement et du
#  déchiffrement, puis vérification (hors chrono) que le déchiffré == l'original.
#
#  Temps réel : perf_counter() (précis à la microseconde) -> une valeur par exécution.
#  Temps CPU  : process_time(). Sous Windows il n'avance que par pas de 15,6 ms, donc une
#               valeur isolée est imprécise ; la MOYENNE sur les N exécutions, elle, est
#               fiable si N est assez grand (le script prévient sinon).

def pic_memoire(f):
    """Pic de mémoire allouée (octets) pendant f()."""
    gc.collect(); tracemalloc.start()
    r = f()
    pic = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return r, pic


def chrono(f):
    """Exécute f() une fois -> (résultat, temps réel en s, temps CPU en s)."""
    c0, t0 = time.process_time(), time.perf_counter()
    r = f()
    t1, c1 = time.perf_counter(), time.process_time()
    return r, t1 - t0, c1 - c0


def etape2_performances(packages, chunks, n):
    ligne(f"ÉTAPE 2 — Exécution de chaque combinaison N = {n} fois (chiffrement + déchiffrement)")
    lignes, cpu_imprecis = [], False
    for p in packages:
        firmware = os.urandom(p)
        for c in chunks:
            # --- mémoire (1 passe dédiée) : (a) paquet entier (OEM) ; (b) un chunk (TCU) ---
            cek = generate_cek()
            (h, ct), m_enc = pic_memoire(lambda: encrypt_package(cek, firmware, c, CAMPAIGN_ID, VERSION))
            _, m_dec = pic_memoire(lambda: decrypt_chunks(cek, h, ct))
            aes, h1 = AESGCM(cek), new_header(c, c, CAMPAIGN_ID, VERSION)
            un = firmware[:c]
            ct1, m_enc_s = pic_memoire(lambda: encrypt_chunk(aes, h1, 0, un))
            _, m_dec_s = pic_memoire(lambda: decrypt_chunk(aes, h1, 0, ct1))
            del ct, ct1
            # --- 1 exécution d'échauffement (non comptée) ---
            h, ct = encrypt_package(cek, firmware, c, CAMPAIGN_ID, VERSION)
            decrypt_chunks(cek, h, ct)
            del ct

            # --- N exécutions mesurées ---
            gc.collect(); gc.disable()
            for i in range(1, n + 1):
                cek = generate_cek()                                     # nouvelle CEK à chaque exécution
                (h, ct), t_enc, cpu_enc = chrono(
                    lambda: encrypt_package(cek, firmware, c, CAMPAIGN_ID, VERSION))   # CHIFFREMENT
                clair, t_dec, cpu_dec = chrono(lambda: decrypt_chunks(cek, h, ct))      # DÉCHIFFREMENT
                ok = b"".join(clair) == firmware                         # vérification (hors chrono)
                taille = sum(map(len, ct))
                lignes.append({
                    "package_MB": p // MB, "chunk_KB": c // KB, "execution": i, "n_chunks": h.n_chunks,
                    "enc_ms": t_enc * 1e3, "dec_ms": t_dec * 1e3,
                    "enc_cpu_ms": cpu_enc * 1e3, "dec_cpu_ms": cpu_dec * 1e3,
                    "enc_MBps": p / MB / t_enc, "dec_MBps": p / MB / t_dec,
                    "dechiffre_identique": ok,
                    "mem_oem_enc_MB": m_enc / MB, "mem_oem_dec_MB": m_dec / MB,
                    "mem_tcu_enc_KB": m_enc_s / KB, "mem_tcu_dec_KB": m_dec_s / KB,
                    "ciphertext_octets": taille, "overhead_octets": taille - p,
                    "overhead_pct": 100 * (taille - p) / p})
                del ct, clair
                if i % 10 == 0:
                    gc.collect()
            gc.enable()

            d = pd.DataFrame(lignes[-n:])
            if d.enc_cpu_ms.sum() < 500:                                 # < 0,5 s de CPU cumulé
                cpu_imprecis = True
            print(f"  paquet {p // MB:>3} MB | chunk {c // KB:>4} KB | {n} exécutions "
                  f"({d.dechiffre_identique.sum()}/{n} OK) | "
                  f"enc {d.enc_ms.median():7.2f} ms ({d.enc_MBps.median():6.0f} MB/s) | "
                  f"dec {d.dec_ms.median():7.2f} ms ({d.dec_MBps.median():6.0f} MB/s) | "
                  f"CPU moy. {d.enc_cpu_ms.mean():7.2f} ms", flush=True)
        del firmware
    if cpu_imprecis:
        print("\n  Remarque : pour certaines combinaisons, le temps CPU cumulé est < 0,5 s ;\n"
              "  sous Windows sa moyenne est alors approximative. Augmente N pour plus de précision.")
    brut = pd.DataFrame(lignes)
    if not brut.dechiffre_identique.all():
        sys.exit("ARRÊT : au moins une exécution a donné un déchiffré différent de l'original.")
    return brut


def resumer(brut):
    mes = ["enc_ms", "dec_ms", "enc_cpu_ms", "dec_cpu_ms", "enc_MBps", "dec_MBps"]
    g = brut.groupby(["package_MB", "chunk_KB"])
    res = g[mes].agg(["mean", "std", "median"])
    res.columns = [f"{m}_{s}" for m, s in res.columns]
    fixes = g[["n_chunks", "mem_oem_enc_MB", "mem_oem_dec_MB", "mem_tcu_enc_KB",
               "mem_tcu_dec_KB", "ciphertext_octets", "overhead_octets", "overhead_pct"]].first()
    return res.join(fixes).reset_index()


# =============================================================================
#  ÉTAPE 3 — COMPARAISON DES RÉSULTATS
# =============================================================================
def etape3_comparaison(s):
    ligne("ÉTAPE 3 — Comparaison des résultats")
    s = s.copy()
    # (a) entre tailles de chunk : gain de vitesse par rapport aux chunks de 4 KB
    ref = s[s.chunk_KB == min(s.chunk_KB)].set_index("package_MB")["enc_ms_median"]
    s["gain_vs_4KB"] = s.apply(lambda r: ref[r.package_MB] / r.enc_ms_median, axis=1)
    # (b) en % du meilleur débit du même paquet
    best = s.groupby("package_MB")["enc_MBps_median"].transform("max")
    s["pct_du_max"] = 100 * s.enc_MBps_median / best
    # (c) chiffrement vs déchiffrement
    s["ratio_dec_sur_enc"] = s.dec_ms_median / s.enc_ms_median
    # (d) temps CPU vs temps réel
    s["ratio_cpu_sur_reel"] = s.enc_cpu_ms_mean / s.enc_ms_median
    comp = s[["package_MB", "chunk_KB", "n_chunks", "enc_ms_median", "dec_ms_median",
              "enc_MBps_median", "gain_vs_4KB", "pct_du_max", "ratio_dec_sur_enc",
              "ratio_cpu_sur_reel", "overhead_pct", "mem_tcu_enc_KB"]].round(3)

    plus_rapide = s.loc[s.enc_MBps_median.idxmax()]
    plus_lent = s.loc[s.enc_MBps_median.idxmin()]
    p1 = s[s.package_MB == min(s.package_MB)].set_index("chunk_KB")
    txt = [
        f"SYNTHÈSE — {NOM_ALGO}, Stage 1",
        "",
        f"Combinaison la plus rapide : paquet {int(plus_rapide.package_MB)} MB, chunk {int(plus_rapide.chunk_KB)} KB "
        f"-> {plus_rapide.enc_MBps_median:.0f} MB/s",
        f"Combinaison la plus lente  : paquet {int(plus_lent.package_MB)} MB, chunk {int(plus_lent.chunk_KB)} KB "
        f"-> {plus_lent.enc_MBps_median:.0f} MB/s",
        "",
        f"Paquet de {min(s.package_MB)} MB, débit de chiffrement selon le chunk :",
    ] + [f"  {int(c):>4} KB : {r.enc_MBps_median:7.0f} MB/s  ({r.pct_du_max:5.1f} % du max)  "
         f"x{r.gain_vs_4KB:.2f} vs 4 KB  | overhead {r.overhead_pct:.3f} % | RAM TCU {r.mem_tcu_enc_KB:.0f} KB"
         for c, r in p1.iterrows()] + [
        "",
        f"Déchiffrement / chiffrement (médiane des {len(s)} combinaisons) : x{s.ratio_dec_sur_enc.median():.2f}",
        f"Temps CPU / temps réel      (médiane des {len(s)} combinaisons) : x{s.ratio_cpu_sur_reel.median():.2f}",
        f"Débit minimal mesuré : {s.enc_MBps_median.min():.0f} MB/s "
        f"(= {s.enc_MBps_median.min() * 8 / 1000:.1f} Gbit/s)",
    ]
    print("\n".join("  " + t for t in txt))
    return comp, "\n".join(txt) + "\n"


# =============================================================================
#  ÉTAPE 4 — GRAPHIQUES
# =============================================================================
BLEUS = ["#9ec5f4", "#5a9ce8", "#2a78d6", "#174f96"]      # tailles de paquet (ordonnées)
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
    titre = lambda fig: fig.suptitle(NOM_ALGO, fontweight="bold", y=1.02)
    ch, pk = sorted(s.chunk_KB.unique()), sorted(s.package_MB.unique())

    # 1. Débit vs taille de chunk
    fig, axes = plt.subplots(1, 2, figsize=(11, 4), sharey=True)
    for ax, op, t in zip(axes, ["enc", "dec"], ["Chiffrement", "Déchiffrement"]):
        for i, (p, d) in enumerate(s.groupby("package_MB")):
            ax.plot(d.chunk_KB, d[f"{op}_MBps_median"], marker="o", color=BLEUS[i % 4], label=f"{p} MB")
        axe_log2(ax, ch, "KB"); ax.set_ylim(bottom=0)
        ax.set_title(f"{t} — débit"); ax.set_xlabel("Taille de chunk")
    axes[0].set_ylabel("Débit (MB/s)"); axes[1].legend(title="Paquet")
    titre(fig); fig.savefig(dossier / "1_debit.png"); plt.close(fig)

    # 2. Temps vs taille de paquet
    fig, axes = plt.subplots(1, 2, figsize=(11, 4), sharey=True)
    for ax, op, t in zip(axes, ["enc", "dec"], ["Chiffrement", "Déchiffrement"]):
        for i, (c, d) in enumerate(s.groupby("chunk_KB")):
            ax.plot(d.package_MB, d[f"{op}_ms_median"], marker="o", color=COUL[i % 4], label=f"{c} KB")
        axe_log2(ax, pk, "MB"); ax.set_yscale("log")
        ax.set_title(f"{t} — temps"); ax.set_xlabel("Taille du paquet")
    axes[0].set_ylabel("Temps (ms, échelle log)"); axes[1].legend(title="Chunk")
    titre(fig); fig.savefig(dossier / "2_temps.png"); plt.close(fig)

    # 3. Temps réel vs CPU (plus gros paquet)
    g = s[s.package_MB == max(pk)]
    fig, ax = plt.subplots(figsize=(7, 4)); x = range(len(g)); w = 0.2
    for i, (col, nom) in enumerate([("enc_ms_median", "Chiffr. réel"), ("enc_cpu_ms_mean", "Chiffr. CPU"),
                                    ("dec_ms_median", "Déchiffr. réel"), ("dec_cpu_ms_mean", "Déchiffr. CPU")]):
        ax.bar([k + (i - 1.5) * w for k in x], g[col], w * 0.9, color=COUL[i], label=nom)
    ax.set_xticks(list(x)); ax.set_xticklabels([f"{c} KB" for c in g.chunk_KB])
    ax.set_ylabel("ms"); ax.set_title(f"Temps réel vs CPU — paquet {max(pk)} MB"); ax.legend(ncol=2)
    titre(fig); fig.savefig(dossier / "3_cpu.png"); plt.close(fig)

    # 4. Taille du ciphertext et mémoire
    fig, axes = plt.subplots(1, 3, figsize=(15, 4))
    d = s[s.package_MB == max(pk)]
    axes[0].plot(d.chunk_KB, d.overhead_pct, marker="o", color=BLEUS[3])
    axe_log2(axes[0], ch, "KB"); axes[0].set_yscale("log")
    axes[0].set_title("Surcoût en taille (16 B de tag par chunk)")
    axes[0].set_ylabel("% de la taille du paquet"); axes[0].set_xlabel("Taille de chunk")
    for i, (p, d2) in enumerate(s.groupby("package_MB")):
        axes[1].plot(d2.chunk_KB, d2.mem_oem_enc_MB, marker="o", color=BLEUS[i % 4], label=f"{p} MB")
    axe_log2(axes[1], ch, "KB"); axes[1].set_yscale("log")
    axes[1].set_title("Mémoire — paquet entier (OEM)"); axes[1].set_ylabel("Pic (MB)")
    axes[1].set_xlabel("Taille de chunk"); axes[1].legend(title="Paquet", fontsize=8)
    axes[2].plot(d.chunk_KB, d.mem_tcu_enc_KB, marker="o", color=COUL[0], label="Chiffrement")
    axes[2].plot(d.chunk_KB, d.mem_tcu_dec_KB, marker="s", ls="--", color=COUL[1], label="Déchiffrement")
    axe_log2(axes[2], ch, "KB"); axes[2].set_yscale("log", base=2)
    axes[2].set_title("Mémoire — 1 chunk à la fois (TCU)"); axes[2].set_ylabel("Pic (KB)")
    axes[2].set_xlabel("Taille de chunk"); axes[2].legend()
    fig.tight_layout(); titre(fig); fig.savefig(dossier / "4_taille_memoire.png"); plt.close(fig)

    # 5. Comparaison : carte des 16 combinaisons + gain vs 4 KB
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.2))
    piv = s.pivot(index="package_MB", columns="chunk_KB", values="enc_MBps_median")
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
    axes[0].set_title(f"Débit de chiffrement des {len(s)} combinaisons (MB/s)")
    fig.colorbar(im, ax=axes[0], fraction=0.046, pad=0.04)
    npk = comp.package_MB.nunique(); w = 0.8 / npk
    for i, (p, d2) in enumerate(comp.groupby("package_MB")):
        axes[1].bar([k + (i - (npk - 1) / 2) * w for k in range(len(d2))], d2.gain_vs_4KB, w * 0.9,
                    color=BLEUS[i % 4], label=f"{p} MB")
    axes[1].axhline(1, color="#52514e", lw=1)
    axes[1].set_xticks(range(len(ch))); axes[1].set_xticklabels([f"{c} KB" for c in ch])
    axes[1].set_ylabel("Fois plus rapide que 4 KB"); axes[1].set_xlabel("Taille de chunk")
    axes[1].set_title("Gain de vitesse par rapport aux chunks de 4 KB"); axes[1].legend(title="Paquet")
    fig.tight_layout(); titre(fig); fig.savefig(dossier / "5_comparaison.png"); plt.close(fig)

    for f in sorted(dossier.glob("*.png")):
        print(f"  {f}")


# =============================================================================
#  PROGRAMME PRINCIPAL
# =============================================================================
if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, help="nombre d'exécutions par combinaison (demandé si absent)")
    ap.add_argument("--quick", action="store_true", help="seulement les paquets de 1 et 4 MB")
    ap.add_argument("--out", help="dossier des CSV (défaut : OEM/resultats/csv/<brique>)")
    ap.add_argument("--plots", help="dossier des graphiques (défaut : OEM/resultats/plots/<brique>)")
    a = ap.parse_args()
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

    import cryptography
    (out / "machine.txt").write_text(
        f"Algorithme   : {NOM_ALGO}\n"
        f"OS           : {platform.platform()}\n"
        f"CPU          : {platform.processor() or platform.machine()} ({os.cpu_count()} coeurs logiques)\n"
        f"Python       : {sys.version.split()[0]}\n"
        f"cryptography : {cryptography.__version__}\n", encoding="utf-8")
    print(f"\nTerminé. Résultats dans : {out.resolve()}")
