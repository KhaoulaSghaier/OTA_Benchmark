#!/usr/bin/env python3
# =============================================================================
#  VECTEURS DE TEST OFFICIELS — les algorithmes sont-ils corrects ?
# =============================================================================
#
#  Lancer :  python verifier_vecteurs.py
#
#  Ce n'est PAS un benchmark (les mesures sont faites par resource_monitoring/) :
#  on vérifie seulement que chaque brique reproduit les valeurs publiées par les
#  normes. Chiffrement côté OEM, déchiffrement / vérification côté TCU.
#     AES-128-GCM / AES-256-GCM : McGrew & Viega, « The GCM mode », cas 2, 4, 14, 16
#     ChaCha20-Poly1305         : RFC 8439, § 2.8.2
#     ECDSA P-256 / SHA-256     : RFC 6979, annexe A.2.5 (messages « sample » et « test »)
#     Ed25519                   : RFC 8032, § 7.1, test 1
# =============================================================================

import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from config import oem_chiffrement, tcu_dechiffrement, tcu_signature

H = bytes.fromhex
_P_GCM = ("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
          "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
_A_GCM = "feedfacedeadbeeffeedfacedeadbeefabaddad2"
AEAD = {
    "aes128": [("GCM cas 2", "00" * 16, "00" * 12, "00" * 16, "",
                "0388dace60b6a392f328c2b971b2fe78" "ab6e47d42cec13bdf53a67b21257bddf"),
               ("GCM cas 4", "feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888", _P_GCM, _A_GCM,
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
                "5bc94fbc3221a5db94fae95ae7121a47")],
    "aes256": [("GCM cas 14", "00" * 32, "00" * 12, "00" * 16, "",
                "cea7403d4d606b6e074ec5d3baf39d18" "d0d1c8a799996bf0265b98b5d48ab919"),
               ("GCM cas 16", "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
                "cafebabefacedbaddecaf888", _P_GCM, _A_GCM,
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
                "76fc6ece0f4e1768cddf8853bb2d551b")],
    "chacha20": [("RFC 8439 § 2.8.2",
                  "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
                  "070000004041424344454647",
                  "4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
                  "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
                  "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
                  "637265656e20776f756c642062652069742e",
                  "50515253c0c1c2c3c4c5c6c7",
                  "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                  "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                  "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                  "3ff4def08e4b7a9de576d26586cec64b6116" "1ae10b594f09e26a7e902ecbd0600691")],
}
PRIMITIVE = {"aes128": ("aes_gcm_chiffrer", "aes_gcm_dechiffrer"),
             "aes256": ("aes_gcm_chiffrer", "aes_gcm_dechiffrer"),
             "chacha20": ("chacha20poly1305_chiffrer", "chacha20poly1305_dechiffrer")}

ECDSA_D = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"
ECDSA = [(b"sample", "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
          "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"),
         (b"test", "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367",
          "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083")]
ED_SK = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
ED_PK = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
ED_SIG = ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
          "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")


def ligne(nom, ok):
    print(f"  {nom:<48} {'OK' if ok else 'ÉCHEC'}")
    return ok


tout_ok = True
print("Chiffrement authentifié (OEM : chiffrement, TCU : déchiffrement)")
for cle, vecteurs in AEAD.items():
    oem, tcu = oem_chiffrement(cle), tcu_dechiffrement(cle)
    f_ch, f_de = PRIMITIVE[cle]
    for nom, k, n, p, a, attendu in vecteurs:
        k, n, p, a, attendu = H(k), H(n), H(p), H(a), H(attendu)
        tout_ok &= ligne(f"{oem.NOM_ALGO} {nom} chiffrement", getattr(oem, f_ch)(k, n, p, a) == attendu)
        tout_ok &= ligne(f"{oem.NOM_ALGO} {nom} déchiffrement", getattr(tcu, f_de)(k, n, attendu, a) == p)

print("Signature (TCU : vérification de signatures officielles)")
sk = ec.derive_private_key(int(ECDSA_D, 16), ec.SECP256R1())
pk_ecdsa = tcu_signature("ecdsa_p256").charger_cle_publique(
    sk.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))
n = sk.public_key().public_numbers()
tout_ok &= ligne("ECDSA P-256 clé publique = RFC 6979",
                 (f"{n.x:064x}", f"{n.y:064x}") ==
                 ("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
                  "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"))
for msg, r, s in ECDSA:
    sig = encode_dss_signature(int(r, 16), int(s, 16))
    tout_ok &= ligne(f"ECDSA P-256 RFC 6979 « {msg.decode()} »",
                     tcu_signature("ecdsa_p256").verifier(pk_ecdsa, msg, sig))
ed_sk = Ed25519PrivateKey.from_private_bytes(H(ED_SK))
pk_ed = tcu_signature("ed25519").charger_cle_publique(H(ED_PK))
tout_ok &= ligne("Ed25519 RFC 8032 test 1 : signature", ed_sk.sign(b"") == H(ED_SIG))
tout_ok &= ligne("Ed25519 RFC 8032 test 1 : vérification", tcu_signature("ed25519").verifier(pk_ed, b"", H(ED_SIG)))

print("\nBilan :", "tous les vecteurs officiels sont reproduits" if tout_ok else "ÉCHEC")
sys.exit(0 if tout_ok else 1)
