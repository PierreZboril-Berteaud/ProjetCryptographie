"""Lance les démonstrations d'attaques sur un paquet local."""

from src.attacks.attaques_demo import demonstrer_compromission_cle, falsification, demonstrer_rejeu, demonstrer_usurpation
from src.crypto_core.rsa import generer_cle_rsa
from src.protocol.mode_a import creer_message


def main() -> None:
    print("Démonstrations attaques ")

    cle_privee_expediteur, cle_publique_expediteur = generer_cle_rsa()
    cle_privee_destinataire, cle_publique_destinataire = generer_cle_rsa()
    cle_privee_attaquant, _ = generer_cle_rsa()

    # On crée un seul paquet (jamais modifié dans les fonctions, juste copié)
    paquet = creer_message(
        expediteur="Alice",
        destinataire="Bob",
        message="Bonjour Bob",
        compteur=1,
        cle_privee_expediteur=cle_privee_expediteur,
        cle_publique_destinataire=cle_publique_destinataire,
    )

    falsification(paquet, cle_privee_destinataire, cle_publique_expediteur)
    demonstrer_rejeu(paquet, cle_privee_destinataire, cle_publique_expediteur)
    demonstrer_usurpation(paquet, cle_privee_destinataire, cle_privee_attaquant, cle_publique_expediteur)
    demonstrer_compromission_cle(paquet, cle_privee_destinataire)


if __name__ == "__main__":
    main()
