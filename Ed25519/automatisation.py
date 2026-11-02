#!/usr/bin/env python3
# Automatisation du benchmark Manifest signature Ed25519.
# Lancer : python automatisation.py --n 100

import argparse
import gc
import json
import os
import platform
import sys
import time
import tracemalloc
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

RACINE = Path(__file__).resolve().parents[3]          # OTA_Benchmark/
BRIQUE = Path(__file__).resolve().parent.name         # Ed25519
sys.path.insert(0, str(RACINE))
sys.path.insert(0, str(Path(__file__).resolve().parent))                     # signature_ed25519.py
sys.path.insert(0, str(RACINE / "TCU" / "Verification_signature" / BRIQUE))  # verification_ed25519.py

try:
    from config import (KB, MB, CAMPAIGN_ID, VERSION, SIGNATURE_ENTRY_COUNTS,
                        SIGNATURE_CHUNK_SIZE,
                        charger_chiffrement, dossier_csv, dossier_plots)
except ImportError:
    sys.exit("ERREUR : config.py introuvable à la racine du projet (OTA_Benchmark/).")

try:
    # Fichier 1 : la signature (OEM)
    from signature_ed25519 import (NOM_ALGO, SIGNATURE_LEN, PUBLIC_KEY_LEN,
                                   PRIVATE_KEY_LEN, DIGEST_LEN, MANIFEST_FORMAT,
                                   generate_keypair, private_key_bytes,
                                   public_key_bytes, public_key_pem,
                                   manifest_bytes, manifest_digest,
                                   sign_digest, sign_manifest,
                                   build_manifest, manifest_stats)
    # Fichier 2 : la vérification (TCU)
    from verification_ed25519 import (SignatureError, ManifestError,
                                      verify_digest, verify_manifest,
                                      verify_entry, verify_manifest_entries,
                                      verify_manifest_total)
except ImportError:
    sys.exit("ERREUR : signature_ed25519.py (OEM/Signature/Ed25519/) ou "
             "verification_ed25519.py (TCU/Verification_signature/Ed25519/) introuvable.")

# Payload : la brique ChaCha20-Poly1305 du projet, chargée avec un nom unique.
CHIFF, DECHIFF = charger_chiffrement("chacha20")


def ligne(titre):
    print("\n" + "=" * 78 + f"\n  {titre}\n" + "=" * 78, flush=True)


def chrono(f):
    """Exécute f() une fois -> (résultat, temps réel en s, temps CPU en s)."""
    c0, t0 = time.process_time(), time.perf_counter()
    r = f()
    t1, c1 = time.perf_counter(), time.process_time()
    return r, t1 - t0, c1 - c0


def pic_memoire(f):
    """Pic de mémoire allouée par Python (octets) pendant f() (tracemalloc)."""
    gc.collect()
    tracemalloc.start()
    r = f()
    pic = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return r, pic


def entete_depuis_manifeste(manifest: dict):
    """Reconstruit l'en-tête de chiffrement à partir du manifeste reçu.
    C'est ce que fait le TCU : il ne fait pas confiance à un en-tête séparé,
    il relit campagne, version, préfixe de nonce, taille de chunk et nombre de
    chunks dans le manifeste signé."""
    from types import SimpleNamespace
    return SimpleNamespace(
        campaign_id=bytes.fromhex(manifest["campaign_id"]),
        version=manifest["version"],
        nonce_prefix=bytes.fromhex(manifest["nonce_prefix"]),
        chunk_size=manifest["chunk_size"],
        n_chunks=manifest["n_chunks"],
        total_len=manifest["total_len"],
    )


def preparer_paquet(n_entries: int) -> dict:
    """Fabrique un paquet réaliste pour un manifeste de `n_entries` entrées :
       - firmware aléatoire de n_entries x 64 KB ;
       - chiffrement ChaCha20-Poly1305 chunk par chunk ;
       - manifeste décrivant chaque chunk chiffré.
    Le chiffrement et la construction du manifeste sont HORS chrono : ils servent
    seulement à préparer les données de la mesure de signature."""
    total = n_entries * SIGNATURE_CHUNK_SIZE
    firmware = os.urandom(total)
    cek = CHIFF.generate_cek()
    h, chunks = CHIFF.encrypt_package(cek, firmware, SIGNATURE_CHUNK_SIZE,
                                      CAMPAIGN_ID, VERSION)
    if h.n_chunks != n_entries:
        raise RuntimeError(f"{h.n_chunks} chunks au lieu de {n_entries}")
    manifest = build_manifest(h, chunks, CAMPAIGN_ID, VERSION,
                              CHIFF._nonce, CHIFF._aad, algo=CHIFF.NOM_ALGO)
    # Nonce de campagne : valeur de longueur fixe, renouvelée à chaque exécution
    # pour que les octets signés ne soient jamais exactement les mêmes.
    manifest["campaign_nonce"] = os.urandom(8).hex()
    return {"n_entries": n_entries, "firmware": firmware, "cek": cek,
            "h": h, "hdr": entete_depuis_manifeste(manifest),
            "chunks": chunks, "manifest": manifest}


def rejette(f, exceptions=(SignatureError, ManifestError)) -> bool:
    """True si f() lève bien une exception de l'ensemble attendu."""
    try:
        f()
        return False
    except exceptions:
        return True


def etape1_verification():
    """Pour chaque taille de manifeste : signature, vérification, déchiffrement,
    puis 8 attaques qui doivent toutes être détectées."""
    ligne("ÉTAPE 1 — Vérification : signature, entrées, déchiffrement, attaques")
    lignes, attaques = [], []

    for n in SIGNATURE_ENTRY_COUNTS:
        p = preparer_paquet(n)
        manifest, chunks, cek, h, hdr, firmware = (p["manifest"], p["chunks"], p["cek"],
                                                   p["h"], p["hdr"], p["firmware"])
        sk, pk = generate_keypair()
        signature = sign_manifest(sk, manifest)
        stats = manifest_stats(manifest)

        signature_ok = verify_manifest(pk, manifest, signature)
        entrees_ok = verify_manifest_entries(manifest, chunks)
        clair = DECHIFF.decrypt_chunks(cek, hdr, chunks)
        identique = b"".join(clair) == firmware
        stats_cles = {
            "signature_bytes": len(signature),
            "public_key_bytes": len(public_key_bytes(pk)),
            "public_key_pem_bytes": len(public_key_pem(pk)),
            "private_key_bytes": len(private_key_bytes(sk)),
            "manifest_digest_bytes": len(manifest_digest(manifest)),
        }

        # ---- 8 attaques (toutes doivent être rejetées) ----------------------
        m_version = dict(manifest); m_version["version"] = VERSION + 1
        m_entree = dict(manifest)
        m_entree["entries"] = [dict(e) for e in manifest["entries"]]
        m_entree["entries"][n // 2]["ciphertext_sha256"] = "00" * 32
        m_tronque = dict(manifest); m_tronque["entries"] = manifest["entries"][:-1]
        sig_fausse = bytearray(signature); sig_fausse[0] ^= 1
        _, autre_pk = generate_keypair()
        chunks_modifies = list(chunks)
        b = bytearray(chunks_modifies[n // 2]); b[0] ^= 1
        chunks_modifies[n // 2] = bytes(b)
        chunks_permutes = list(chunks); chunks_permutes[0], chunks_permutes[1] = \
            chunks_permutes[1], chunks_permutes[0]

        tests = [
            ("manifeste : version modifiée", lambda: verify_manifest(pk, m_version, signature)),
            ("manifeste : empreinte d'entrée modifiée",
             lambda: verify_manifest(pk, m_entree, signature)),
            ("manifeste : entrée modifiée (contrôle direct)",
             lambda: verify_manifest_entries(m_entree, chunks)),
            ("signature : un bit modifié",
             lambda: verify_manifest(pk, manifest, bytes(sig_fausse))),
            ("clé publique : mauvaise clé",
             lambda: verify_manifest(autre_pk, manifest, signature)),
            ("manifeste : tronqué (entrée supprimée)",
             lambda: verify_manifest_entries(m_tronque, chunks)),
            ("chunk : un bit modifié",
             lambda: verify_manifest_entries(manifest, chunks_modifies)),
            ("chunk : deux chunks permutés",
             lambda: verify_manifest_entries(manifest, chunks_permutes)),
        ]
        detectees = []
        for nom, f in tests:
            detectee = rejette(f)
            detectees.append(detectee)
            attaques.append({"n_entries": n, "attaque": nom,
                             "detectee": detectee,
                             "resultat": "OK" if detectee else "NON DÉTECTÉE"})

        resultat = (signature_ok and entrees_ok and identique and all(detectees))
        lignes.append({
            "n_entries": n, "n_chunks": h.n_chunks,
            "package_MB": (n * SIGNATURE_CHUNK_SIZE) / MB,
            "manifest_bytes": stats["manifest_bytes"],
            "manifest_bytes_per_entry": stats["manifest_bytes_per_entry"],
            "manifest_format": MANIFEST_FORMAT,
            **stats_cles,
            "signature_valide": signature_ok,
            "entrees_valides": entrees_ok,
            "dechiffre_identique": identique,
            "attaque_manifeste": detectees[0] and detectees[1],
            "attaque_entree": detectees[2],
            "attaque_signature": detectees[3],
            "attaque_cle": detectees[4],
            "attaque_troncature": detectees[5],
            "attaque_chunk": detectees[6] and detectees[7],
            "resultat": "PASS" if resultat else "FAIL",
        })
        print(f"  manifeste {n:>3} entrées | {stats['manifest_bytes']:>6} octets "
              f"({stats['manifest_bytes_per_entry']:>5.1f} o/entrée) | "
              f"signature={signature_ok} entrées={entrees_ok} déchiffré={identique} | "
              f"attaques {sum(detectees)}/{len(detectees)} détectées -> "
              f"{'PASS' if resultat else 'FAIL'}", flush=True)

    df = pd.DataFrame(lignes)
    df_attaques = pd.DataFrame(attaques)
    print(f"\n  Bilan : {(df.resultat == 'PASS').sum()}/{len(df)} tailles de manifeste PASS ; "
          f"{df_attaques.detectee.sum()}/{len(df_attaques)} attaques détectées")
    return df, df_attaques


def etape2_performances(n_reps: int):
    """Pour chaque taille de manifeste, N exécutions de :
         - génération de paire de clés Ed25519 (mesurée à part) ;
         - signature du manifeste (canonicalisation + SHA-256 + Ed25519) ;
         - vérification de la signature + contrôle des entrées ;
         - chiffrement et déchiffrement ChaCha20-Poly1305 du paquet.
    Le manifeste reçoit un nonce de campagne différent à chaque exécution pour
    que les octets signés ne soient jamais exactement les mêmes."""
    ligne(f"ÉTAPE 2 — Exécution de chaque taille N = {n_reps} fois")
    lignes = []

    for n in SIGNATURE_ENTRY_COUNTS:
        p = preparer_paquet(n)
        manifest, chunks, cek, h, hdr, firmware = (p["manifest"], p["chunks"], p["cek"],
                                                   p["h"], p["hdr"], p["firmware"])
        stats = manifest_stats(manifest)

        # --- mémoire : une passe dédiée par opération (hors chrono) ----------
        sk0, pk0 = generate_keypair()
        sig0 = sign_manifest(sk0, manifest)
        _, m_sign = pic_memoire(lambda: sign_manifest(sk0, manifest))
        _, m_verif = pic_memoire(lambda: verify_manifest_total(pk0, manifest, sig0, chunks))
        _, m_manifest = pic_memoire(lambda: manifest_bytes(manifest))

        # --- échauffement (non compté) ---------------------------------------
        sk, pk = generate_keypair()
        sig_echauffement = sign_manifest(sk, manifest)
        verify_manifest_total(pk, manifest, sig_echauffement, chunks)
        CHIFF.encrypt_package(cek, firmware, SIGNATURE_CHUNK_SIZE, CAMPAIGN_ID, VERSION)
        DECHIFF.decrypt_chunks(cek, hdr, chunks)

        gc.collect(); gc.disable()
        for i in range(1, n_reps + 1):
            # Nouvelle paire de clés à chaque exécution : la génération est
            # mesurée séparément, elle ne pollue pas le temps de signature.
            (sk, pk), t_keygen, cpu_keygen = chrono(generate_keypair)

            m = dict(manifest)
            m["campaign_nonce"] = os.urandom(8).hex()      # 16 caractères, taille fixe

            # --- signature : décomposition + mesure totale -------------------
            digest, t_hash_s, cpu_hash_s = chrono(lambda: manifest_digest(m))
            sig, t_ed_s, cpu_ed_s = chrono(lambda: sign_digest(sk, digest))
            _, t_sign, cpu_sign = chrono(lambda: sign_manifest(sk, m))

            # --- vérification : décomposition + mesure totale ----------------
            digest_v, t_hash_v, cpu_hash_v = chrono(lambda: manifest_digest(m))
            _, t_ed_v, cpu_ed_v = chrono(lambda: verify_digest(pk, digest_v, sig))
            _, t_verif_sig, cpu_verif_sig = chrono(lambda: verify_manifest(pk, m, sig))
            _, t_entries, cpu_entries = chrono(lambda: verify_manifest_entries(m, chunks))
            _, t_verif_total, cpu_verif_total = chrono(
                lambda: verify_manifest_total(pk, m, sig, chunks))

            # --- payload ChaCha20-Poly1305 (contexte de bout en bout) --------
            _, t_enc, cpu_enc = chrono(
                lambda: CHIFF.encrypt_package(cek, firmware, SIGNATURE_CHUNK_SIZE,
                                              CAMPAIGN_ID, VERSION))
            clair, t_dec, cpu_dec = chrono(lambda: DECHIFF.decrypt_chunks(cek, hdr, chunks))
            identique = b"".join(clair) == firmware
            taille_paquet = n * SIGNATURE_CHUNK_SIZE

            lignes.append({
                "n_entries": n, "n_chunks": h.n_chunks, "execution": i,
                "package_MB": taille_paquet / MB,
                "manifest_bytes": stats["manifest_bytes"],
                "manifest_bytes_per_entry": stats["manifest_bytes_per_entry"],
                "manifest_digest_bytes": DIGEST_LEN,
                "signature_bytes": SIGNATURE_LEN,
                "public_key_bytes": PUBLIC_KEY_LEN,
                "public_key_pem_bytes": len(public_key_pem(pk)),
                "private_key_bytes": PRIVATE_KEY_LEN,
                # signature (ms)
                "sign_ms": t_sign * 1e3,
                "sign_cpu_ms": cpu_sign * 1e3,
                "sign_hash_ms": t_hash_s * 1e3,
                "sign_ed25519_ms": t_ed_s * 1e3,
                "sign_hash_cpu_ms": cpu_hash_s * 1e3,
                "sign_ed25519_cpu_ms": cpu_ed_s * 1e3,
                "sign_MBps": stats["manifest_bytes"] / MB / t_sign,
                "sign_us_par_entree": t_sign * 1e6 / n,
                # vérification (ms)
                "verify_ms": t_verif_sig * 1e3,
                "verify_cpu_ms": cpu_verif_sig * 1e3,
                "verify_total_ms": t_verif_total * 1e3,
                "verify_total_cpu_ms": cpu_verif_total * 1e3,
                "verify_hash_ms": t_hash_v * 1e3,
                "verify_ed25519_ms": t_ed_v * 1e3,
                "verify_entries_ms": t_entries * 1e3,
                "verify_hash_cpu_ms": cpu_hash_v * 1e3,
                "verify_ed25519_cpu_ms": cpu_ed_v * 1e3,
                "verify_entries_cpu_ms": cpu_entries * 1e3,
                "verify_MBps": stats["manifest_bytes"] / MB / t_verif_sig,
                "verify_us_par_entree": t_verif_sig * 1e6 / n,
                # clés
                "keygen_ms": t_keygen * 1e3,
                "keygen_cpu_ms": cpu_keygen * 1e3,
                # payload
                "chacha_encrypt_ms": t_enc * 1e3,
                "chacha_decrypt_ms": t_dec * 1e3,
                "chacha_encrypt_cpu_ms": cpu_enc * 1e3,
                "chacha_decrypt_cpu_ms": cpu_dec * 1e3,
                "chacha_encrypt_MBps": taille_paquet / MB / t_enc,
                "chacha_decrypt_MBps": taille_paquet / MB / t_dec,
                "roundtrip_ms": (t_sign + t_enc + t_verif_total + t_dec) * 1e3,
                # mémoire (pic Python, une passe dédiée)
                "mem_sign_KB": m_sign / KB,
                "mem_verif_KB": m_verif / KB,
                "mem_manifest_KB": m_manifest / KB,
                # contrôles
                "signature_valide": True,
                "entrees_valides": True,
                "dechiffre_identique": identique,
            })
            del clair
            if i % 10 == 0:
                gc.collect()
        gc.enable()

        d = pd.DataFrame(lignes[-n_reps:])
        print(f"  manifeste {n:>3} entrées | {d.sign_ms.median():7.3f} ms signature "
              f"({d.sign_MBps.median():6.1f} MB/s) | {d.verify_ms.median():7.3f} ms "
              f"vérif. signature ({d.verify_total_ms.median():7.3f} ms avec entrées) | "
              f"CPU {d.sign_cpu_ms.mean():6.3f}/{d.verify_cpu_ms.mean():6.3f} ms | "
              f"RAM {d.mem_sign_KB.iloc[0]:6.1f}/{d.mem_verif_KB.iloc[0]:6.1f} KB | "
              f"ChaCha20 {d.chacha_encrypt_ms.median():6.2f}/"
              f"{d.chacha_decrypt_ms.median():6.2f} ms", flush=True)
        del p

    brut = pd.DataFrame(lignes)
    if not (brut.signature_valide.all() and brut.entrees_valides.all()
            and brut.dechiffre_identique.all()):
        sys.exit("ARRÊT : au moins une exécution a échoué un contrôle d'intégrité.")
    return brut


def resumer(brut: pd.DataFrame) -> pd.DataFrame:
    """Agrège les N exécutions : moyenne, écart-type et médiane par taille de manifeste."""
    mes = ["sign_ms", "sign_cpu_ms", "sign_hash_ms", "sign_ed25519_ms",
           "sign_hash_cpu_ms", "sign_ed25519_cpu_ms", "sign_MBps", "sign_us_par_entree",
           "verify_ms", "verify_cpu_ms", "verify_hash_ms", "verify_ed25519_ms",
           "verify_entries_ms", "verify_hash_cpu_ms", "verify_ed25519_cpu_ms",
           "verify_entries_cpu_ms", "verify_MBps", "verify_us_par_entree",
           "verify_total_ms", "verify_total_cpu_ms",
           "keygen_ms", "keygen_cpu_ms",
           "chacha_encrypt_ms", "chacha_decrypt_ms",
           "chacha_encrypt_cpu_ms", "chacha_decrypt_cpu_ms",
           "chacha_encrypt_MBps", "chacha_decrypt_MBps", "roundtrip_ms"]
    g = brut.groupby("n_entries")
    res = g[mes].agg(["mean", "std", "median"])
    res.columns = [f"{m}_{s}" for m, s in res.columns]
    fixes = g[["n_chunks", "package_MB", "manifest_bytes", "manifest_bytes_per_entry",
               "manifest_digest_bytes", "signature_bytes", "public_key_bytes",
               "public_key_pem_bytes", "private_key_bytes",
               "mem_sign_KB", "mem_verif_KB", "mem_manifest_KB"]].first()
    return res.join(fixes).reset_index()


def etape3_comparaison(s: pd.DataFrame):
    ligne("ÉTAPE 3 — Comparaison des tailles de manifeste")
    s = s.copy()
    ref = s[s.n_entries == s.n_entries.min()].iloc[0]
    s["sign_x_vs_10"] = s.sign_ms_median / ref.sign_ms_median
    s["verify_x_vs_10"] = s.verify_ms_median / ref.verify_ms_median
    s["verify_total_x_vs_10"] = s.verify_total_ms_median / ref.verify_total_ms_median
    s["manifest_x_vs_10"] = s.manifest_bytes / ref.manifest_bytes
    s["signature_pct_manifeste"] = 100 * s.signature_bytes / s.manifest_bytes
    s["manifeste_pct_paquet"] = 100 * s.manifest_bytes / (s.package_MB * MB)
    s["sign_ms_par_entree"] = s.sign_ms_median / s.n_entries
    s["verify_ms_par_entree"] = s.verify_ms_median / s.n_entries
    s["signature_ms_par_entree"] = s.sign_ed25519_ms_median / s.n_entries
    s["verify_ms_par_entree_ed"] = s.verify_ed25519_ms_median / s.n_entries

    comp = s[["n_entries", "n_chunks", "package_MB", "manifest_bytes",
              "manifest_bytes_per_entry", "manifest_x_vs_10",
              "sign_ms_median", "sign_x_vs_10", "sign_us_par_entree_median",
              "verify_ms_median", "verify_x_vs_10", "verify_us_par_entree_median",
              "verify_total_ms_median", "verify_total_x_vs_10",
              "sign_cpu_ms_mean", "verify_cpu_ms_mean",
              "signature_bytes", "public_key_bytes", "public_key_pem_bytes",
              "signature_pct_manifeste", "manifeste_pct_paquet",
              "mem_sign_KB", "mem_verif_KB"]].round(4)

    plus_grand = s.loc[s.manifest_bytes.idxmax()]
    txt = [
        "SYNTHÈSE — Manifest signature Ed25519 + payload ChaCha20-Poly1305",
        "",
        f"Nombre d'exécutions par taille : {int(s.n_reps.iloc[0]) if 'n_reps' in s else 'N'}",
        f"Signature Ed25519 : {SIGNATURE_LEN} octets ; clé publique : {PUBLIC_KEY_LEN} octets "
        f"bruts ({int(s.public_key_pem_bytes.iloc[0])} octets PEM) ; "
        f"empreinte signée : {DIGEST_LEN} octets SHA-256.",
        "",
        "Pour chaque taille de manifeste (médiane sur N exécutions) :",
    ]
    for _, r in s.iterrows():
        txt.append(
            f"  {int(r.n_entries):>3} entrées : manifeste {int(r.manifest_bytes):>6} octets "
            f"({r.manifest_bytes_per_entry:5.1f} o/entrée) | "
            f"signature {r.sign_ms_median:7.3f} ms (CPU {r.sign_cpu_ms_mean:7.3f} ms) | "
            f"vérif. signature {r.verify_ms_median:7.3f} ms "
            f"(total {r.verify_total_ms_median:7.3f} ms avec entrées) | "
            f"RAM {r.mem_sign_KB:6.1f}/{r.mem_verif_KB:6.1f} KB")
    txt += [
        "",
        f"Manifeste le plus grand : {int(plus_grand.n_entries)} entrées -> "
        f"{int(plus_grand.manifest_bytes)} octets, soit "
        f"{plus_grand.manifeste_pct_paquet:.4f} % du paquet de "
        f"{plus_grand.package_MB:.2f} MB.",
        "",
        "Lecture : le temps de signature et de vérification Ed25519 est presque "
        "constant ; la légère croissance avec le nombre d'entrées vient de la "
        "sérialisation JSON et du SHA-256 du manifeste, pas de l'opération Ed25519.",
        f"Coût marginal par entrée (10 -> 100) : "
        f"{(plus_grand.sign_ms_median - ref.sign_ms_median) / (plus_grand.n_entries - ref.n_entries) * 1e3:.2f} µs "
        f"pour la signature ; "
        f"{(plus_grand.verify_ms_median - ref.verify_ms_median) / (plus_grand.n_entries - ref.n_entries) * 1e3:.2f} µs "
        f"pour la vérification.",
        f"La signature de {SIGNATURE_LEN} octets représente "
        f"{s.signature_pct_manifeste.min():.2f} à {s.signature_pct_manifeste.max():.2f} % "
        f"de la taille du manifeste.",
    ]
    print("\n".join("  " + t for t in txt))
    return comp, "\n".join(txt) + "\n"


BLEUS = ["#9ec5f4", "#5a9ce8", "#2a78d6", "#174f96"]
COUL = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#8e44ad"]
plt.rcParams.update({"axes.spines.top": False, "axes.spines.right": False,
                     "axes.grid": True, "grid.color": "#e4e3df", "lines.linewidth": 2,
                     "figure.dpi": 130, "savefig.bbox": "tight",
                     "legend.frameon": False})


def etiquettes(s):
    return [f"{int(x)} entrées" for x in s.n_entries]


def etape4_graphiques(s: pd.DataFrame, dossier: Path):
    ligne("ÉTAPE 4 — Génération des graphiques")
    dossier.mkdir(parents=True, exist_ok=True)
    x = np.arange(len(s))
    lab = etiquettes(s)

    # 1. Taille du manifeste ------------------------------------------------
    fig, ax = plt.subplots(figsize=(7, 4))
    barres = ax.bar(x, s.manifest_bytes / KB, color=BLEUS[2], width=0.6)
    for b, octets, par in zip(barres, s.manifest_bytes, s.manifest_bytes_per_entry):
        ax.text(b.get_x() + b.get_width() / 2, b.get_height(),
                f"{int(octets)} o\n({par:.0f} o/entrée)", ha="center", va="bottom",
                fontsize=8)
    ax.set_xticks(x); ax.set_xticklabels(lab)
    ax.set_xlabel("Nombre d'entrées du manifeste")
    ax.set_ylabel("Taille du manifeste (KB)")
    ax.set_title("Taille du manifeste selon le nombre d'entrées")
    ax.set_ylim(0, (s.manifest_bytes / KB).max() * 1.22)
    fig.savefig(dossier / "1_manifeste.png"); plt.close(fig)

    # 2. Temps de signature et de vérification ------------------------------
    fig, ax = plt.subplots(figsize=(7.5, 4))
    ax.bar(x - 0.2, s.sign_ms_median, 0.4, yerr=s.sign_ms_std, capsize=3,
           color=COUL[0], label="Signature")
    ax.bar(x + 0.2, s.verify_ms_median, 0.4, yerr=s.verify_ms_std, capsize=3,
           color=COUL[1], label="Vérification")
    for xi, v in zip(x - 0.2, s.sign_ms_median):
        ax.text(xi, v, f"{v:.3f}", ha="center", va="bottom", fontsize=8)
    for xi, v in zip(x + 0.2, s.verify_ms_median):
        ax.text(xi, v, f"{v:.3f}", ha="center", va="bottom", fontsize=8)
    ax.set_xticks(x); ax.set_xticklabels(lab)
    ax.set_xlabel("Nombre d'entrées du manifeste"); ax.set_ylabel("Temps (ms)")
    ax.set_title("Temps de signature et de vérification Ed25519")
    ax.legend()
    ax.set_ylim(0, max(s.verify_ms_median.max(), s.sign_ms_median.max()) * 1.25)
    fig.savefig(dossier / "2_temps.png"); plt.close(fig)

    # 3. Temps CPU ----------------------------------------------------------
    fig, ax = plt.subplots(figsize=(7.5, 4))
    ax.bar(x - 0.2, s.sign_cpu_ms_mean, 0.4, color=COUL[0], label="Signature CPU")
    ax.bar(x + 0.2, s.verify_cpu_ms_mean, 0.4, color=COUL[1], label="Vérification CPU")
    ax.set_xticks(x); ax.set_xticklabels(lab)
    ax.set_xlabel("Nombre d'entrées du manifeste"); ax.set_ylabel("Temps CPU (ms)")
    ax.set_title("Temps CPU de la signature et de la vérification")
    ax.legend()
    fig.savefig(dossier / "3_cpu.png"); plt.close(fig)

    # 4. Mémoire ------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(7.5, 4))
    ax.bar(x - 0.2, s.mem_sign_KB, 0.4, color=COUL[2], label="Pic signature")
    ax.bar(x + 0.2, s.mem_verif_KB, 0.4, color=COUL[3], label="Pic vérification")
    for xi, v in zip(x - 0.2, s.mem_sign_KB):
        ax.text(xi, v, f"{v:.0f}", ha="center", va="bottom", fontsize=8)
    for xi, v in zip(x + 0.2, s.mem_verif_KB):
        ax.text(xi, v, f"{v:.0f}", ha="center", va="bottom", fontsize=8)
    ax.set_xticks(x); ax.set_xticklabels(lab)
    ax.set_xlabel("Nombre d'entrées du manifeste")
    ax.set_ylabel("Pic d'allocation Python (KB)")
    ax.set_title("Mémoire pendant la signature et la vérification")
    ax.legend()
    ax.set_ylim(0, max(s.mem_sign_KB.max(), s.mem_verif_KB.max()) * 1.2)
    fig.savefig(dossier / "4_memoire.png"); plt.close(fig)

    # 5. Tailles fixes (signature, clés, empreinte) -------------------------
    fig, ax = plt.subplots(figsize=(7.5, 4))
    noms = ["Signature\nEd25519", "Clé publique\nbrute", "Clé publique\nPEM",
            "Empreinte\nSHA-256", "Clé privée\n(graine)"]
    vals = [SIGNATURE_LEN, PUBLIC_KEY_LEN, int(s.public_key_pem_bytes.iloc[0]),
            DIGEST_LEN, PRIVATE_KEY_LEN]
    couleurs = [COUL[0], COUL[2], BLEUS[2], BLEUS[1], COUL[4]]
    barres = ax.bar(noms, vals, color=couleurs, width=0.62)
    for b, v in zip(barres, vals):
        ax.text(b.get_x() + b.get_width() / 2, v, f"{v} o", ha="center",
                va="bottom", fontsize=9)
    ax.set_ylabel("Taille (octets)")
    ax.set_title("Tailles fixes de la brique Manifest signature")
    ax.set_ylim(0, max(vals) * 1.2)
    fig.savefig(dossier / "5_tailles_fixes.png"); plt.close(fig)

    # 6. Décomposition signer / vérifier -----------------------------------
    fig, axes = plt.subplots(1, 2, figsize=(11, 4), sharey=True)
    for ax, prefixe, titre in ((axes[0], "sign", "Signature"),
                               (axes[1], "verify", "Vérification")):
        bas = np.zeros(len(s))
        composants = ([("Sérialisation + SHA-256", f"{prefixe}_hash_ms_median", BLEUS[1]),
                       ("Ed25519", f"{prefixe}_ed25519_ms_median", COUL[0])]
                      if prefixe == "sign" else
                      [("Sérialisation + SHA-256", f"{prefixe}_hash_ms_median", BLEUS[1]),
                       ("Ed25519", f"{prefixe}_ed25519_ms_median", COUL[0]),
                       ("Contrôle des entrées", f"{prefixe}_entries_ms_median", COUL[2])])
        for nom, col, c in composants:
            ax.bar(x, s[col], 0.6, bottom=bas, color=c, label=nom)
            bas = bas + s[col].values
        ax.set_xticks(x); ax.set_xticklabels(lab)
        ax.set_title(titre); ax.set_xlabel("Nombre d'entrées du manifeste")
        ax.legend(fontsize=8)
    axes[0].set_ylabel("Temps (ms)")
    fig.suptitle("Décomposition du temps : manifeste vs Ed25519", fontweight="bold", y=1.02)
    fig.tight_layout(); fig.savefig(dossier / "6_decomposition.png"); plt.close(fig)

    # 7. Bout en bout : signature + ChaCha20-Poly1305 -----------------------
    fig, ax = plt.subplots(figsize=(8, 4.2))
    bas = np.zeros(len(s))
    for nom, col, c in [("ChaCha20 chiffrement", "chacha_encrypt_ms_median", COUL[0]),
                        ("Signature Ed25519", "sign_ms_median", COUL[2]),
                        ("Vérification Ed25519", "verify_ms_median", COUL[3]),
                        ("Contrôle des entrées", "verify_entries_ms_median", BLEUS[2]),
                        ("ChaCha20 déchiffrement", "chacha_decrypt_ms_median", COUL[1])]:
        ax.bar(x, s[col], 0.6, bottom=bas, color=c, label=nom)
        bas = bas + s[col].values
    for xi, v in zip(x, bas):
        ax.text(xi, v, f"{v:.1f} ms", ha="center", va="bottom", fontsize=8)
    ax.set_xticks(x); ax.set_xticklabels(lab)
    ax.set_xlabel("Nombre d'entrées du manifeste")
    ax.set_ylabel("Temps (ms)")
    ax.set_title("Aller-retour complet : signature + payload ChaCha20-Poly1305")
    ax.legend(fontsize=8)
    ax.set_ylim(0, bas.max() * 1.15)
    fig.savefig(dossier / "7_bout_en_bout.png"); plt.close(fig)

    for f in sorted(dossier.glob("*.png")):
        print(f"  {f}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, help="nombre d'exécutions par taille de manifeste")
    ap.add_argument("--out", help="dossier des CSV (défaut : OEM/resultats/csv/Ed25519)")
    ap.add_argument("--plots", help="dossier des graphiques (défaut : OEM/resultats/plots/Ed25519)")
    a = ap.parse_args()

    n = a.n
    while not n or n < 1:
        try:
            n = int(input("Nombre d'exécutions N par taille de manifeste (ex. 10, 100) : "))
        except ValueError:
            n = 0

    out = Path(a.out) if a.out else dossier_csv(BRIQUE)
    plots = Path(a.plots) if a.plots else dossier_plots(BRIQUE)
    out.mkdir(parents=True, exist_ok=True)
    plots.mkdir(parents=True, exist_ok=True)

    verif, attaques = etape1_verification()
    verif.to_csv(out / "verification.csv", index=False)
    attaques.to_csv(out / "attaques.csv", index=False)
    if (verif.resultat != "PASS").any():
        sys.exit("ARRÊT : au moins une taille de manifeste a échoué la vérification "
                 "(voir verification.csv).")

    brut = etape2_performances(n)
    resume = resumer(brut)
    resume["n_reps"] = n
    brut.to_csv(out / "mesures_brutes.csv", index=False)
    resume.to_csv(out / "resume.csv", index=False)

    comp, synthese = etape3_comparaison(resume)
    comp.to_csv(out / "comparaison.csv", index=False)
    (out / "synthese.txt").write_text(synthese, encoding="utf-8")

    # Exemples de manifestes (10 et 100 entrées) pour inspection dans le rapport.
    for taille in (SIGNATURE_ENTRY_COUNTS[0], SIGNATURE_ENTRY_COUNTS[-1]):
        p = preparer_paquet(taille)
        (out / f"manifeste_exemple_{taille}_entrees.json").write_text(
            json.dumps(p["manifest"], indent=2, ensure_ascii=False), encoding="utf-8")

    etape4_graphiques(resume, plots)

    import cryptography
    (out / "machine.txt").write_text(
        f"Algorithme        : {NOM_ALGO} (manifeste) + {CHIFF.NOM_ALGO} (payload)\n"
        f"OS                : {platform.platform()}\n"
        f"CPU               : {platform.processor() or platform.machine()} "
        f"({os.cpu_count()} coeurs logiques)\n"
        f"Python            : {sys.version.split()[0]}\n"
        f"cryptography      : {cryptography.__version__}\n"
        f"pandas            : {pd.__version__}\n"
        f"matplotlib        : {matplotlib.__version__}\n"
        f"Date              : {datetime.now().isoformat(timespec='seconds')}\n"
        f"N exécutions      : {n}\n"
        f"Entrées           : {', '.join(map(str, SIGNATURE_ENTRY_COUNTS))}\n"
        f"Taille de chunk   : {SIGNATURE_CHUNK_SIZE} octets "
        f"({SIGNATURE_CHUNK_SIZE // KB} KB)\n",
        encoding="utf-8")

    print(f"\nTerminé. Résultats dans : {out.resolve()}")
    print(f"Graphiques dans        : {plots.resolve()}")
