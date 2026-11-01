#!/usr/bin/env python3
# =============================================================================
#  PIPELINE OTA DE BOUT EN BOUT — comment les briques s'enchaînent
# =============================================================================
#
#  Lancer :  python pipeline_ota.py                                    (AES-128 + Merkle)
#            python pipeline_ota.py --chiffrement chacha20
#            python pipeline_ota.py --digest chaine --chiffrement chacha20
#            python pipeline_ota.py --digest flat --chiffrement aes256
#            python pipeline_ota.py --aes 256 --paquet 16 --chunk 16  (ancien nom)
#
#  Ce script ne mesure pas de benchmark : il MONTRE que les fichiers du projet
#  fonctionnent ensemble, dans l'ordre du protocole, et que les briques se
#  combinent librement (une brique de digest × une brique de chiffrement).
#
#    OEM (Phase 1)
#      1. CEK aléatoire + chiffrement du paquet chunk par chunk
#         -> OEM/Chiffrement/ (Aes128 | Aes256 | Chacha20Poly1305), chiffrement.py
#      2. Brique de digest sur les chunks CHIFFRÉS -> empreinte publiée
#         -> OEM/Hash/MerkleTree/ (racine + preuves)  ou  OEM/Hash/ChaineHash/ (digest final)
#            ou  OEM/Hash/FlatHashList/ (digest de la liste + une empreinte par chunk)
#      3. Manifeste = en-tête du chiffrement + empreinte (à signer par la brique
#         « Manifest signature »)
#    Diffusion (Phases 2 à 4) : chaque chunk chiffré part avec sa preuve, s'il y en a une
#    VÉHICULE / TCU
#      4. Vérification du digest de chaque chunk AVANT déchiffrement
#         -> TCU/Verification_hash/MerkleTree/verification_merkle.py  ou
#            TCU/Verification_hash/ChaineHash/verification_chaine.py  ou
#            TCU/Verification_hash/FlatHashList/verification_flat.py
#      5. Déchiffrement + vérification des tags (Phase 5)
#         -> TCU/Dechiffrement/<Algo>/dechiffrement.py
#
#  Les trois briques de digest se distinguent ici :
#     Merkle  : une preuve par chunk -> un chunk se vérifie seul, accès direct ;
#               la preuve dépend de la taille du paquet (log2 du nombre de chunks).
#     Chaîne  : pas de preuve -> le paquet se vérifie d'un bloc, en mémoire
#               constante ; il faut tous les blobs.
#     Liste   : une empreinte par chunk (diffusée avec lui) + un digest unique qui
#               authentifie la liste -> un chunk se vérifie seul en un seul hachage ;
#               le surcoût est linéaire (32 octets par chunk) au lieu de log2(n).
#
#  Scénarios d'attaque montrés : chunk modifié en route, faux chunk fabriqué par un véhicule
#  compromis qui connaît la CEK, chunks permutés, chunk manquant.
# =============================================================================

import argparse
import hashlib
import json
import os
import time
from types import SimpleNamespace

from config import (KB, MB, CAMPAIGN_ID, VERSION, BRIQUES_CHIFFREMENT, BRIQUES_DIGEST,
                    charger_chiffrement, charger_digest, classe_aead)

ap = argparse.ArgumentParser()
ap.add_argument("--chiffrement", choices=sorted(BRIQUES_CHIFFREMENT), default="aes128",
                help="brique de chiffrement du paquet")
ap.add_argument("--digest", choices=sorted(BRIQUES_DIGEST), default="merkle",
                help="brique de digest calculée sur les chunks chiffrés")
ap.add_argument("--aes", type=int, choices=[128, 256],
                help="ancien nom : équivaut à --chiffrement aes128 / aes256")
ap.add_argument("--paquet", type=int, default=4, help="taille du paquet en MB")
ap.add_argument("--chunk", type=int, default=64, help="taille de chunk en KB")
a = ap.parse_args()

nom_chiff = f"aes{a.aes}" if a.aes else a.chiffrement

# Chargement des briques du projet (noms uniques : les briques portent les mêmes noms de fichiers)
CHIFF, DECHIFF = charger_chiffrement(nom_chiff)
CONSTR, VERIF = charger_digest(a.digest)
AEAD = classe_aead(CHIFF)                      # AESGCM ou ChaCha20Poly1305


# =============================================================================
#  ADAPTATEURS DE DIGEST
#  Les briques n'ont pas la même interface : on les ramène à une seule pour
#  que le reste du pipeline ne dépende pas du digest choisi.
# =============================================================================
class AdaptateurMerkle:
    NOM = "Merkle tree SHA-256"
    CHAMP = "merkle_root"

    def construire(self, chunks):
        levels = CONSTR.build_tree(chunks)
        return {"racine": CONSTR.root_of(levels), "preuves": CONSTR.all_proofs(levels)}

    def diffuser(self, chunks, emetteur):
        return [(i, c, emetteur["preuves"][i]) for i, c in enumerate(chunks)]

    def verifier(self, recus, emetteur, n):
        for i, (_idx, c, p) in enumerate(recus):
            if not VERIF.verify_chunk(c, i, n, p, emetteur["racine"]):
                return f"REJET Merkle : chunk {i} ne correspond pas à la racine signée (non déchiffré)"
        return None

    def note_manifeste(self, n):
        return f"racine unique de {CONSTR.HASH_LEN} octets ; preuve par chunk de " \
               f"{CONSTR.tree_depth(n) * CONSTR.HASH_LEN} octets au maximum"


class AdaptateurChaine:
    NOM = "Chaîne de hachage SHA-256"
    CHAMP = "chaine_digest"

    def construire(self, chunks):
        chaine = CONSTR.build_chaine(chunks)
        return {"digest": CONSTR.root_of(chaine), "maillons": CONSTR.maillons_diffuses(chaine)}

    def diffuser(self, chunks, emetteur):
        # chaque chunk part avec le maillon (32 o) qui permet de vérifier le chunk SUIVANT
        return [(i, c, emetteur["maillons"][i]) for i, c in enumerate(chunks)]

    def verifier(self, recus, emetteur, n):
        v = VERIF.VerificateurChaine(emetteur["digest"], n)
        try:
            for _i, c, m in recus:                              # dans l'ordre de réception
                v.recevoir(c, m)
            v.terminer()
        except VERIF.IntegrityError as e:
            return f"REJET chaîne : {e} (non déchiffré)"
        return None

    def note_manifeste(self, n):
        return f"digest de {CONSTR.HASH_LEN} octets ; 1 maillon de {CONSTR.HASH_LEN} octets " \
               f"diffusé avec chaque chunk, vérification chunk par chunk dans l'ordre"


class AdaptateurFlat:
    NOM = "Liste plate de hachages SHA-256"
    CHAMP = "flat_digest"

    def construire(self, chunks):
        liste = CONSTR.build_liste(chunks)
        return {"digest": CONSTR.root_of(liste), "empreintes": CONSTR.empreintes_diffusees(liste)}

    def diffuser(self, chunks, emetteur):
        # chaque chunk part avec SON empreinte (32 o) : c'est la « preuve » de cette brique
        return [(i, c, emetteur["empreintes"][i]) for i, c in enumerate(chunks)]

    def verifier(self, recus, emetteur, n):
        try:
            VERIF.verify_package([c for _i, c, _p in recus], [p for _i, _c, p in recus],
                                 emetteur["digest"], n)
        except VERIF.IntegrityError as e:
            return f"REJET liste : {e} (non déchiffré)"
        return None

    def note_manifeste(self, n):
        return f"digest de {CONSTR.HASH_LEN} octets ; 1 empreinte de {CONSTR.HASH_LEN} octets " \
               f"diffusée avec chaque chunk, chaque chunk se vérifie seul (liste authentifiée d'abord)"


ADAPTATEURS = {"merkle": AdaptateurMerkle, "chaine": AdaptateurChaine, "flat": AdaptateurFlat}
DIGEST = ADAPTATEURS[a.digest]()


def etape(titre):
    print(f"\n--- {titre} " + "-" * max(0, 70 - len(titre)))


def chrono(f):
    t0 = time.perf_counter(); r = f(); return r, (time.perf_counter() - t0) * 1e3


# =============================================================================
#  CÔTÉ OEM
# =============================================================================
print(f"Combinaison testée : chiffrement {CHIFF.NOM_ALGO} + digest {DIGEST.NOM}")
firmware = os.urandom(a.paquet * MB)
etape(f"OEM 1 — chiffrement {CHIFF.NOM_ALGO} (paquet {a.paquet} MB, chunks {a.chunk} KB)")
cek = CHIFF.generate_cek()
(h, chiffres), t = chrono(lambda: CHIFF.encrypt_package(cek, firmware, a.chunk * KB, CAMPAIGN_ID, VERSION))
print(f"{h.n_chunks} chunks chiffrés ({sum(map(len, chiffres))} octets) en {t:.2f} ms")

etape(f"OEM 2 — {DIGEST.NOM} sur les chunks chiffrés")
emetteur, t = chrono(lambda: DIGEST.construire(chiffres))
racine = emetteur["racine"] if "racine" in emetteur else emetteur["digest"]
print(f"empreinte calculée en {t:.2f} ms ; {DIGEST.CHAMP} = {racine.hex()[:32]}...")
print(f"manifeste : {DIGEST.note_manifeste(h.n_chunks)}")

etape("OEM 3 — manifeste (publié, puis signé par la brique « Manifest signature »)")
manifeste = {
    "campaign_id": h.campaign_id.hex(), "version": h.version, "algo": CHIFF.NOM_ALGO,
    "digest_algo": DIGEST.NOM, "nonce_prefix": h.nonce_prefix.hex(), "chunk_size": h.chunk_size,
    "n_chunks": h.n_chunks, "total_len": h.total_len, DIGEST.CHAMP: racine.hex(),
}
octets_manifeste = json.dumps(manifeste, sort_keys=True).encode()
print(json.dumps(manifeste, indent=2))
print(f"empreinte SHA-256 du manifeste (c'est elle qui est signée) : "
      f"{hashlib.sha256(octets_manifeste).hexdigest()[:32]}...")

# Diffusion : (index, chunk chiffré, preuve éventuelle). La CEK, elle, voyage protégée par CP-ABE.
diffusion = DIGEST.diffuser(chiffres, emetteur)


# =============================================================================
#  CÔTÉ VÉHICULE (TCU)
# =============================================================================
def tcu(recus, manifeste, cek):
    """Ce que fait le véhicule : le digest d'abord (sans clé), puis le chiffrement (avec la CEK)."""
    racine = bytes.fromhex(manifeste[DIGEST.CHAMP])
    n = manifeste["n_chunks"]
    # 4. Vérification du digest AVANT tout déchiffrement
    if len(recus) != n:
        return f"REJET {DIGEST.NOM} : {len(recus)} chunks reçus au lieu de {n}"
    err = DIGEST.verifier(recus, {"racine": racine, "digest": racine}, n)
    if err:
        return err
    # 5. Déchiffrement : l'en-tête est reconstruit à partir du manifeste
    hdr = SimpleNamespace(campaign_id=bytes.fromhex(manifeste["campaign_id"]),
                          version=manifeste["version"], nonce_prefix=bytes.fromhex(manifeste["nonce_prefix"]),
                          chunk_size=manifeste["chunk_size"], n_chunks=n, total_len=manifeste["total_len"])
    try:
        clair = DECHIFF.decrypt_package(cek, hdr, [c for _, c, _ in recus])
    except DECHIFF.IntegrityError as e:
        return f"REJET {CHIFF.NOM_ALGO} : {e}"
    return "ACCEPTÉ : firmware identique à l'original" if clair == firmware else "ERREUR : firmware différent"


etape("TCU 4+5 — réception normale")
(res, t) = chrono(lambda: tcu(diffusion, manifeste, cek))
print(f"{res}  ({t:.2f} ms pour vérifier + déchiffrer)")

etape("Attaques")
k = h.n_chunks // 2

modifie = list(diffusion)
b = bytearray(modifie[k][1]); b[10] ^= 1
modifie[k] = (k, bytes(b), modifie[k][2])
print(f"  chunk modifié en route (edge/diffuseur)    -> {tcu(modifie, manifeste, cek)}")

# Un véhicule compromis connaît la CEK : il fabrique un chunk dont le TAG est valide.
faux_clair = os.urandom(a.chunk * KB)
faux_chiffre = CHIFF.encrypt_chunk(AEAD(cek), h, k, faux_clair)
try:                                                   # preuve que le tag du faux chunk est VALIDE
    DECHIFF.decrypt_chunk(AEAD(cek), h, k, faux_chiffre)
    print("  (le faux chunk passe la vérification AEAD : seule la brique de digest peut le bloquer)")
except DECHIFF.IntegrityError:
    pass
forge = list(diffusion); forge[k] = (k, faux_chiffre, forge[k][2])
print(f"  faux chunk avec tag valide (CEK volée)     -> {tcu(forge, manifeste, cek)}")

if h.n_chunks >= 2:
    permute = list(diffusion); permute[0], permute[1] = permute[1], permute[0]
    print(f"  chunks permutés                            -> {tcu(permute, manifeste, cek)}")
print(f"  chunk manquant                             -> {tcu(diffusion[:-1], manifeste, cek)}")

print(f"\nÀ retenir : le tag AEAD prouve qu'un chunk n'a pas été modifié par quelqu'un SANS la clé ;"
      f"\nl'empreinte signée ({DIGEST.NOM}) prouve qu'il vient bien de l'OEM, même face à un "
      f"détenteur de la CEK.")
