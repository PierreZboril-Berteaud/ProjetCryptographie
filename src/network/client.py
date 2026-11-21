"""Client Alice : crée un paquet et l'envoie à Mallory."""

import socket
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from src.network.network_utils import envoyer, paquet_vers_dict
from src.protocol.mode_a import creer_message


DOSSIER_CLES = Path(__file__).resolve().parents[1] / "keystore" / "cles"


def main():
    cle_alice = DOSSIER_CLES / "alice.key.pem"
    cle_bob = DOSSIER_CLES / "bob.pub.pem"

    if not cle_alice.exists() or not cle_bob.exists():
        print("ERREUR : lancez d'abord server.py pour créer les clés.")
        return

    cle_privee_alice = serialization.load_pem_private_key(cle_alice.read_bytes(), password=None)
    cle_publique_bob = serialization.load_pem_public_key(cle_bob.read_bytes())

    texte = input("Message d'Alice pour Bob : ").strip()
    if not texte:
        print("Le message ne peut pas être vide.")
        return

    paquet = creer_message(
        expediteur="Alice",
        destinataire="Bob",
        message=texte,
        compteur=1,
        cle_privee_expediteur=cle_privee_alice,
        cle_publique_destinataire=cle_publique_bob,
    )

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connexion:
        connexion.connect(("127.0.0.1", 5001))
        envoyer(connexion, paquet_vers_dict(paquet))

    print("Alice a envoyé le paquet à Mallory.")


if __name__ == "__main__":
    main()
