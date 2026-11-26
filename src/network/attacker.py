"""Intermédiaire Mallory : reçoit puis transmet ou modifie un paquet."""

import argparse
import base64
import socket
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from src.attacks.attaques_demo import (
    dechiffrer_avec_cle_compromise,
    falsifier_texte_chiffre_json,
    signer_paquet_avec_nouvelle_cle,
)
from src.network.network_utils import envoyer, recevoir
from src.protocol.packet import Paquet


DOSSIER_CLES = Path(__file__).resolve().parents[1] / "keystore" / "cles"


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
            # on suppose que Mallory possède la clé privée RSA conservée localement par Bob.
            paquet = dict_vers_paquet(donnees)
            cle_bob = serialization.load_pem_private_key(
                (DOSSIER_CLES / "bob.key.pem").read_bytes(),
                password=None,
            )
            texte = dechiffrer_avec_cle_compromise(
                paquet, cle_bob
            )
            print(f"Mallory récupère l'ancien message : {texte}")


if __name__ == "__main__":
    main()
