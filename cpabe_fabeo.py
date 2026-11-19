#!/usr/bin/env python3
# =============================================================================
#  SCHÉMA FABEO (CP-ABE) — Riepel & Wee, ACM CCS 2022
# =============================================================================
#
#  Code repris SANS MODIFICATION de l'algorithme depuis le dépôt des auteurs :
#     https://github.com/DoreenRiepel/FABEO   (fichier FABEO/fabeo22cp/__init__.py)
#  Seule adaptation : l'outil de politique (MSP) est importé depuis Charm
#  (charm.toolbox.msp, identique) au lieu du module local du dépôt d'origine,
#  pour fonctionner avec Charm-Crypto 0.62 comme BSW07, Waters11 et AC17.
#
#  FABEO en bref (CP-ABE) :
#     - politique convertie en matrice LSSS (MSP), univers d'attributs illimité
#       (chaque attribut est haché vers G1) ;
#     - clé secrète : n+1 éléments de G1 + 1 de G2 (n attributs) ;
#     - chiffré : n éléments de G1 + 2 de G2 + 1 de GT (n feuilles) ;
#     - Decrypt : 3 couplages, QUEL QUE SOIT n ;
#     - sécurité adaptative prouvée dans le modèle du groupe générique + oracle aléatoire.
#  Utilisé par cpabe_commun.py (ALGOS["fabeo"]).
#
#  Licence du code d'origine (MIT) :
#     MIT License
#
#     Copyright (c) 2017 Shashank Agrawal
#
#     Permission is hereby granted, free of charge, to any person obtaining a copy
#     of this software and associated documentation files (the "Software"), to deal
#     in the Software without restriction, including without limitation the rights
#     to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
#     copies of the Software, and to permit persons to whom the Software is
#     furnished to do so, subject to the following conditions:
#
#     The above copyright notice and this permission notice shall be included in all
#     copies or substantial portions of the Software.
#
#     THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
#     IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
#     FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
#     AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
#     LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
#     OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
#     SOFTWARE.
# =============================================================================

from charm.toolbox.pairinggroup import PairingGroup, ZR, G1, G2, GT, pair
from charm.toolbox.ABEnc import ABEnc
from charm.toolbox.msp import MSP

debug = False

class FABEO22CPABE(ABEnc):
    def __init__(self, group_obj, verbose=False):
        ABEnc.__init__(self)
        self.name = "FABEO CP-ABE"
        self.group = group_obj
        self.util = MSP(self.group, verbose)

    def setup(self):
        """
        Generates public key and master secret key.
        """

        if debug:
            print('\nSetup algorithm:\n')

        # pick a random element from the two source groups and pair them
        g1 = self.group.random(G1)
        g2 = self.group.random(G2)
        e_g1g2 = pair(g1, g2)
        
        alpha = self.group.random(ZR)

        # now compute various parts of the public parameters
        e_g1g2_alpha = e_g1g2 ** alpha

        # the master secret and public key
        msk = {'alpha': alpha}
        pk = {'g1': g1, 'g2': g2, 'e_g1g2_alpha': e_g1g2_alpha}

        return pk, msk

    def keygen(self, pk, msk, attr_list):
        """
        Generate a key for a list of attributes.
        """

        if debug:
            print('\nKey generation algorithm:\n')

        r = self.group.random(ZR)
        g2_r = pk['g2'] ** r

        sk1 = {}
        for attr in attr_list:
            attrHash = self.group.hash(attr, G1)
            sk1[attr] = attrHash ** r
        
        bHash = self.group.hash(str(self.group.order()+1), G1) # ZR+1
        
        sk2 = pk['g1'] ** msk['alpha'] * bHash ** r

        return {'attr_list': attr_list, 'g2_r': g2_r, 'sk1': sk1, 'sk2': sk2}

    def encrypt(self, pk, msg, policy_str):
        """
        Encrypt a message msg under a policy string.
        """

        if debug:
            print('\nEncryption algorithm:\n')

        policy = self.util.createPolicy(policy_str)
        mono_span_prog = self.util.convert_policy_to_msp(policy)
        num_cols = self.util.len_longest_row

        # pick randomness
        s1 = self.group.random(ZR)
        sprime = self.group.random(ZR)

        g2_s1 = pk['g2'] ** s1
        g2_sprime = pk['g2'] ** sprime
        
        # pick random shares
        v = [s1]
        for i in range(num_cols-1):
            rand = self.group.random(ZR)
            v.append(rand)
        
        bHash = self.group.hash(str(self.group.order()+1), G1) # ZR+1

        ct = {}
        for attr, row in mono_span_prog.items():
            attr_stripped = self.util.strip_index(attr)
            attrHash = self.group.hash(attr_stripped, G1)
            len_row = len(row)
            Mivtop = sum(i[0] * i[1] for i in zip(row, v[:len_row]))
            ct[attr] = bHash ** Mivtop * attrHash ** sprime
            
        # compute the e(g, h)^(As) * m term
        Cp = pk['e_g1g2_alpha'] ** s1
        Cp = Cp * msg

        return {'policy': policy, 'g2_s1': g2_s1, 'g2_sprime': g2_sprime, 'ct': ct, 'Cp': Cp}

    def decrypt(self, pk, ctxt, key):
        """
        Decrypt ciphertext ctxt with key key.
        """

        if debug:
            print('\nDecryption algorithm:\n')

        nodes = self.util.prune(ctxt['policy'], key['attr_list'])
        # print(nodes)
        if not nodes:
            print ("Policy not satisfied.")
            return None

        prod_sk = 1
        prod_ct = 1
        for node in nodes:
            attr = node.getAttributeAndIndex()
            attr_stripped = self.util.strip_index(attr)  # no need, re-use not allowed

            prod_sk *= key['sk1'][attr_stripped]
            prod_ct *= ctxt['ct'][attr]
        
        e0 = pair(key['sk2'], ctxt['g2_s1'])
        e1 = pair(prod_sk, ctxt['g2_sprime'])
        e2 = pair(prod_ct, key['g2_r'])

        kem = e0 * (e1/e2)

        return ctxt['Cp'] / kem