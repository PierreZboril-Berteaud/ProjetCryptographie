"""Client Alice : crée un paquet et l'envoie à Mallory."""

import socket

from src.network.network_utils import envoyer, paquet_vers_dict
from src.protocol.mode_a import creer_message
from src.keystore.keystore import charger_cle_publique, ouvrir_coffre


def main():
    try:
        cle_privee_alice = ouvrir_coffre("Alice")
        cle_publique_bob = charger_cle_publique("Bob")
    except (FileNotFoundError, RuntimeError, ValueError) as erreur:
        print(f"Impossible d'ouvrir les identités réseau : {erreur}")
        return

    texte = input("Message d'Alice pour Bob : ").strip()
    if not texte:
        print("Le message ne peut pas être vide.")
        return

    paquet = creer_message(expediteur="Alice", destinataire="Bob", message=texte, compteur=1,
        cle_privee_expediteur=cle_privee_alice,
        cle_publique_destinataire=cle_publique_bob,
    )

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connexion:
        connexion.connect(("127.0.0.1", 5001))
        envoyer(connexion, paquet_vers_dict(paquet))

    print("Alice a envoyé le paquet à Mallory.")


if __name__ == "__main__":
    main()
