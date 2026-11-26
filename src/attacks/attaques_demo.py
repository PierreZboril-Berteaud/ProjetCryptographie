"""Petites démonstrations locales des limites et protections du protocole."""

from copy import copy
import base64

from src.crypto_core.aes import dechiffrer
from src.crypto_core.rsa import (
    dechiffrer_cle,
    generer_cle_rsa,
    signer,
)
from src.protocol.mode_a import lire_message
from src.protocol.packet import Paquet
from src.protocol.replay import ProtectionRejeu


def falsifier_texte_chiffre_json(donnees: dict) :
    """Modifie un octet du texte chiffré dans un paquet déjà au format JSON."""
    texte = bytearray(base64.b64decode(donnees["texte_chiffre"]))
    if not texte:
        raise ValueError("Le texte chiffré est vide.")

    texte[-1] ^= 1
    donnees["texte_chiffre"] = base64.b64encode(bytes(texte)).decode("ascii")
    return donnees


def signer_paquet_avec_nouvelle_cle(paquet: Paquet) :
    """signe un paquet avec une clé RSA"""
    paquet_forge = copy(paquet)
    cle_privee_attaquant, _ = generer_cle_rsa()
    paquet_forge.signature = signer(
        cle_privee_attaquant, paquet_forge.donnees_a_signer()
    )
    return paquet_forge


def dechiffrer_avec_cle_compromise(paquet: Paquet, cle_privee_destinataire) :
    """lecture d'un ancien paquet après compromission"""
    cle_aes = dechiffrer_cle(cle_privee_destinataire, paquet.cle_session_chiffree)
    texte = dechiffrer(cle_aes, paquet.nonce, paquet.texte_chiffre)
    return texte.decode("utf-8")


def falsification(paquet: Paquet, cle_privee_destinataire ,cle_publique_expediteur,) :
    """Modifie un paquet sans refaire la signature"""
    print("\n1. Falsification d'un paquet")

    paquet_modifie = copy(paquet)

    # On change le dernier octet du texte chiffré.
    texte = paquet_modifie.texte_chiffre
    paquet_modifie.texte_chiffre = texte[:-1] + bytes([texte[-1] ^ 1])

    try:
        lire_message(paquet_modifie, paquet.destinataire, cle_privee_destinataire, cle_publique_expediteur, ProtectionRejeu())
    except ValueError as erreur:
        if "Signature invalide" in str(erreur):
            print(f"Rejet attendu : {erreur}")
        else:
            print(f"Le paquet est rejeté, mais pour une autre raison : {erreur}")
    else:
        print("ERREUR : le paquet modifié a été accepté.")


def demonstrer_rejeu(paquet: Paquet, cle_privee_destinataire, cle_publique_expediteur) :
    """Reçoit deux fois le paquet"""
    print("\n2. Rejeu")

    protection = ProtectionRejeu()
    texte = lire_message(paquet,paquet.destinataire, cle_privee_destinataire, cle_publique_expediteur, protection)
    print(f"Première réception acceptée : {texte}")

    try:
        lire_message(paquet, paquet.destinataire, cle_privee_destinataire, cle_publique_expediteur,protection)
    except ValueError as erreur:
        print(f"Deuxième réception refusée : {erreur}")
    else:
        print("ERREUR : le rejeu aurait dû être refusé.")

    texte = lire_message(paquet, paquet.destinataire, cle_privee_destinataire, cle_publique_expediteur,ProtectionRejeu())
    print(f"Après redémarrage simulé, le paquet est accepté : {texte}")


def demonstrer_usurpation(paquet: Paquet, cle_privee_destinataire, cle_privee_attaquant, cle_publique_expediteur_attendu) :
    """Signe avec une autre clé, puis vérifie avec la clé attendue."""
    print("\n3. Usurpation d'identité")

    paquet_2= copy(paquet)
    paquet_2.signature = signer(cle_privee_attaquant, paquet_2.donnees_a_signer())

    try:
        lire_message(paquet_2, paquet.destinataire, cle_privee_destinataire, cle_publique_expediteur_attendu,ProtectionRejeu())
    except ValueError as erreur:
        if "Signature invalide" in str(erreur):
            print(f"Usurpation refusée comme prévu : {erreur}")
        else:
            print(f"Le paquet est rejeté, mais pour une autre raison : {erreur}")
    else:
        print("ERREUR : la signature de l'autre clé a été acceptée.")


def demonstrer_compromission_cle(paquet: Paquet,cle_privee_destinataire) :
    """Déchiffre un ancien paquet si la clé RSA du destinataire est compromise."""
    print("\n4. Compromission ultérieure de la clé RSA")

    # RSA-OAEP protège la clé AES. La clé privée RSA permet de la retrouver.
    cle_aes = dechiffrer_cle(cle_privee_destinataire, paquet.cle_session_chiffree)
    texte = dechiffrer(cle_aes, paquet.nonce, paquet.texte_chiffre)
    print(f"Ancien message récupéré : {texte.decode('utf-8')}")
    print("Cela illustre l'absence de forward secrecy dans le mode A.")
