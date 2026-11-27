"""Intermédiaire Mallory : reçoit puis transmet ou modifie un paquet."""

import argparse
import base64
from copy import copy
import socket

from src.crypto_core.aes import dechiffrer
from src.crypto_core.rsa import dechiffrer_cle, generer_cle_rsa, signer
from src.keystore.keystore import ouvrir_coffre
from src.network.network_utils import envoyer, recevoir
from src.protocol.packet import Paquet


def falsifier_texte_chiffre_json(donnees: dict) -> dict:
    """Modifie un octet du texte chiffré dans un paquet déjà au format JSON."""
    texte = bytearray(base64.b64decode(donnees["texte_chiffre"]))
    if not texte:
        raise ValueError("Le texte chiffré est vide.")

    texte[-1] ^= 1
    donnees["texte_chiffre"] = base64.b64encode(bytes(texte)).decode("ascii")
    return donnees


def signer_paquet_avec_nouvelle_cle(paquet: Paquet) -> Paquet:
    """Signe une copie du paquet avec une nouvelle clé RSA."""
    paquet_forge = copy(paquet)
    cle_privee_attaquant, _ = generer_cle_rsa()
    paquet_forge.signature = signer(
        cle_privee_attaquant, paquet_forge.donnees_a_signer()
    )
    return paquet_forge


def dechiffrer_avec_cle_compromise(
    paquet: Paquet, cle_privee_destinataire
) -> str:
    """Déchiffre un paquet avec la clé privée compromise du destinataire."""
    cle_aes = dechiffrer_cle(
        cle_privee_destinataire, paquet.cle_session_chiffree
    )
    texte = dechiffrer(cle_aes, paquet.nonce, paquet.texte_chiffre)
    return texte.decode("utf-8")


def dict_vers_paquet(donnees):
    """Reconstruit un objet Paquet à partir du JSON."""
    return Paquet(
        expediteur=donnees["expediteur"],
        destinataire=donnees["destinataire"],
        compteur=donnees["compteur"],
        horodatage=donnees["horodatage"],
        nonce=base64.b64decode(donnees["nonce"]),
        cle_session_chiffree=base64.b64decode(
            donnees["cle_session_chiffree"]
        ),
        texte_chiffre=base64.b64decode(donnees["texte_chiffre"]),
        signature=base64.b64decode(donnees["signature"]),
    )


def paquet_vers_dict(paquet):
    """Convertit un paquet en JSON."""
    import src.network.network_utils as utils
    return utils.paquet_vers_dict(paquet)


def transmettre(donnees):
    """Envoie le paquet"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connexion:
        connexion.connect(("127.0.0.1", 5000))
        envoyer(connexion, donnees)


def main():
    choix = argparse.ArgumentParser(description="Attaquant Mallory")
    choix.add_argument("mode", nargs="?", default="interception",
        choices=["interception", "falsification", "rejeu", "usurpation", "compromission"],
    )
    arguments = choix.parse_args()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        conn.bind(("127.0.0.1", 5001))
        conn.listen(1)
        print(f"Mallory  écoute sur 127.0.0.1:5001 [{arguments.mode}]")

        connexion, adresse = conn.accept()
        with connexion:
            donnees = recevoir(connexion)

        if arguments.mode == "interception":
            print("Paquet reçu par Mallory :")
            print(donnees)
            transmettre(donnees)
            print("Mallory a transmis le paquet sans modification.")

        elif arguments.mode == "falsification":
            donnees = falsifier_texte_chiffre_json(donnees)
            transmettre(donnees)
            print("Mallory a modifié le texte chiffré.")

        elif arguments.mode == "rejeu":
            transmettre(donnees)
            print("Mallory a envoyé le paquet une première fois.")
            transmettre(donnees)
            print("Mallory a rejoué le même paquet une deuxième fois.")

        elif arguments.mode == "usurpation":
            paquet = dict_vers_paquet(donnees)
            paquet_forge = signer_paquet_avec_nouvelle_cle(paquet)
            transmettre(paquet_vers_dict(paquet_forge))
            print("Mallory a signé le paquet avec une autre clé privée.")

        elif arguments.mode == "compromission":
            print(
                "Démo contrôlée : déverrouillez volontairement le coffre de Bob "
                "pour simuler une clé privée compromise."
            )
            paquet = dict_vers_paquet(donnees)
            cle_bob = ouvrir_coffre("Bob")
            texte = dechiffrer_avec_cle_compromise(paquet, cle_bob)
            print(f"Mallory récupère l'ancien message : {texte}")


if __name__ == "__main__":
    main()
