"""Demonstration simple d'un message chiffre entre deux personnes."""

import base64
import json

from src.crypto_core.rsa import generer_cle_rsa
from src.protocol.mode_a import creer_message, lire_message
from src.protocol.replay import ProtectionRejeu


def main() -> None:
    """Chiffre un message pour sender puis le dechiffre."""
    print("Messagerie hybride - demonstration locale")

    expediteur = input("Nom de l'expediteur: ").strip() or "sender"
    destinataire = input("Nom du destinataire: ").strip() or "receiver"
    texte = input("Message a envoyer: ")

    if not texte:
        print("Le message ne peut pas etre vide.")
        return

    print("\nCreation des cles temporaires...")
    cle_privee_expediteur, _ = generer_cle_rsa()
    cle_privee_destinataire, cle_publique_destinataire = generer_cle_rsa()

    paquet = creer_message(expediteur,destinataire,texte,
        compteur=1,
        cle_privee_expediteur=cle_privee_expediteur,
        cle_publique_destinataire=cle_publique_destinataire,
    )

    paquet_affiche = {
        "cle_session_chiffree": base64.b64encode(
            paquet.cle_session_chiffree
        ).decode("ascii"),
        "compteur": paquet.compteur,
        "destinataire": paquet.destinataire,
        "expediteur": paquet.expediteur,
        "horodatage": paquet.horodatage,
        "nonce": base64.b64encode(paquet.nonce).decode("ascii"),
        "signature": base64.b64encode(paquet.signature).decode("ascii"),
        "texte_chiffre": base64.b64encode(paquet.texte_chiffre).decode("ascii"),
    }

    print("\nVoici le paquet transmis (le message est chiffre):")
    print(json.dumps(paquet_affiche, indent=2, sort_keys=True))

    # Dans cette demo, le paquet passe directement d'sender a Bob en memoire.
    receiver = ProtectionRejeu()
    texte_recu = lire_message(
        paquet,
        destinataire,
        cle_privee_destinataire,
        cle_privee_expediteur.public_key(),
        receiver,
    )
    print(f"\n{destinataire} a recu: {texte_recu}")

    try:
        lire_message(
            paquet,
            destinataire,
            cle_privee_destinataire,
            cle_privee_expediteur.public_key(),
            receiver,
        )
    except ValueError as erreur:
        print(f"Le rejeu du meme paquet est refuse: {erreur}")


if __name__ == "__main__":
    main()
