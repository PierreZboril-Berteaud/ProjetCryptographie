"""Serveur Bob : reçoit les paquets sur le port 5000."""

import socket
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from src.crypto_core.rsa import (
    export_pem,
    export_pem_public,
    generer_cle_rsa,
)
from src.protocol.mode_a import lire_message
from src.protocol.packet import Paquet
from src.protocol.replay import ProtectionRejeu
from src.network.network_utils import recevoir


DOSSIER_CLES = Path(__file__).resolve().parents[1] / "keystore" / "cles"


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
    """Crée les clés locales une fois pour la démonstration."""
    DOSSIER_CLES.mkdir(exist_ok=True)

    alice_privee = DOSSIER_CLES / "alice.key.pem"
    alice_publique = DOSSIER_CLES / "alice.pub.pem"
    bob_privee = DOSSIER_CLES / "bob.key.pem"
    bob_publique = DOSSIER_CLES / "bob.pub.pem"

    if not bob_privee.exists() or not bob_publique.exists():
        cle_privee_bob, cle_publique_bob = generer_cle_rsa()

        bob_privee.write_bytes(export_pem(cle_privee_bob))
        bob_publique.write_bytes(export_pem_public(cle_publique_bob))

    if not alice_privee.exists() or not alice_publique.exists():
        cle_privee_alice, cle_publique_alice = generer_cle_rsa()
        alice_privee.write_bytes(export_pem(cle_privee_alice))
        alice_publique.write_bytes(export_pem_public(cle_publique_alice))

    cle_privee_bob = serialization.load_pem_private_key(bob_privee.read_bytes(), password=None)
    cle_publique_alice = serialization.load_pem_public_key(alice_publique.read_bytes())

    return cle_privee_bob, cle_publique_alice


def main():
    cle_privee_bob, cle_publique_alice = preparer_cles()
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
