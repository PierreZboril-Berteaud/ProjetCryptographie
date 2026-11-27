"""Serveur Bob : reçoit les paquets sur le port 5000."""

import socket
from src.protocol.mode_a import lire_message
from src.protocol.packet import Paquet
from src.protocol.replay import ProtectionRejeu
from src.network.network_utils import recevoir
from src.keystore.keystore import charger_cle_publique, ouvrir_coffre


def decoder_paquet(donnees):
    """Reconstruit un objet Paquet à partir du JSON reçu."""
    import base64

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


def preparer_cles():
    """Ouvre le coffre de Bob et charge la clé publique de confiance d'Alice."""
    cle_privee_bob = ouvrir_coffre("Bob")
    cle_publique_alice = charger_cle_publique("Alice")
    return cle_privee_bob, cle_publique_alice


def main():
    try:
        cle_privee_bob, cle_publique_alice = preparer_cles()
    except (FileNotFoundError, RuntimeError, ValueError) as erreur:
        print(f"Impossible d'ouvrir les identités réseau : {erreur}")
        return

    protection_rejeu = ProtectionRejeu()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as serveur:
        serveur.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        serveur.bind(("127.0.0.1", 5000))
        serveur.listen(5)
        print("Bob est en écoute sur 127.0.0.1:5000")

        while True:
            connexion, adresse = serveur.accept()
            with connexion:
                try:
                    donnees = recevoir(connexion)
                    paquet = decoder_paquet(donnees)
                    texte = lire_message(
                        paquet,
                        "Bob",
                        cle_privee_bob,
                        cle_publique_alice,
                        protection_rejeu,
                    )
                    print(f"Bob a reçu : {texte}")
                except ValueError as erreur:
                    print(f"PAQUET REFUSÉ : {erreur}")
                except Exception as erreur:
                    print(f"Erreur : {erreur}")


if __name__ == "__main__":
    main()
