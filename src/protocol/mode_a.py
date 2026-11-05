"""Envoi et reception de messages en mode A (RSA-OAEP + AES-GCM)."""

import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa

from src.crypto_core.aes import dechiffrer, generer_cle_aes, chiffrer
from src.crypto_core.rsa import chiffrer_cle,dechiffrer_cle,signer,verifier_signature

from src.protocol.packet import Paquet
from src.protocol.replay import ProtectionRejeu


def creer_message(expediteur, destinataire, message, compteur,cle_privee_expediteur, cle_publique_destinataire) -> Paquet:
    """Chiffre un texte, protege sa cle AES avec RSA et signe le paquet."""
    if not message:
        raise ValueError("Le message ne peut pas etre vide.")
    if compteur < 1:
        raise ValueError("Le compteur doit commencer a 1.")

    paquet = Paquet(
        expediteur=expediteur,
        destinataire=destinataire,
        compteur=compteur,
        horodatage=int(time.time()),
        nonce=b"",
        cle_session_chiffree=b"",
        texte_chiffre=b"",
        signature=b"",
    )

    cle_session = generer_cle_aes()
    nonce, texte_chiffre = chiffrer(cle_session, message.encode("utf-8"))

    paquet_sans_signature = Paquet(
        expediteur=paquet.expediteur,
        destinataire=paquet.destinataire,
        compteur=paquet.compteur,
        horodatage=paquet.horodatage,
        nonce=nonce,
        cle_session_chiffree=chiffrer_cle(cle_publique_destinataire, cle_session),
        texte_chiffre=texte_chiffre,
        signature=b"",
    )
    signature = signer(
        cle_privee_expediteur, paquet_sans_signature.donnees_a_signer()
    )
    return Paquet(
        expediteur=paquet_sans_signature.expediteur,
        destinataire=paquet_sans_signature.destinataire,
        compteur=paquet_sans_signature.compteur,
        horodatage=paquet_sans_signature.horodatage,
        nonce=paquet_sans_signature.nonce,
        cle_session_chiffree=paquet_sans_signature.cle_session_chiffree,
        texte_chiffre=paquet_sans_signature.texte_chiffre,
        signature=signature,
    )


def lire_message(paquet, utilisateur, cle_privee_destinataire, cle_publique_expediteur, protection_rejeu,) -> str:
    """Verifie puis dechiffre un message; en cas d'echec, le compteur reste intact."""
    
    if paquet.destinataire != utilisateur:
        raise ValueError("Ce paquet n'est pas destine a cet utilisateur.")
    
    verif = verifier_signature(cle_publique_expediteur, paquet.signature, paquet.donnees_a_signer())
    if verif == False:
        raise ValueError("Signature invalide: le paquet a ete modifie ou falsifie.")

    protection_rejeu.verifier(paquet.expediteur, paquet.destinataire, paquet.compteur)

    cle_session = dechiffrer_cle(cle_privee_destinataire, paquet.cle_session_chiffree)
    
    try:
        message = dechiffrer(cle_session, paquet.nonce, paquet.texte_chiffre)
    
    except InvalidTag as erreur:
        raise ValueError("Authentification AES-GCM echouee.") from erreur

    protection_rejeu.enregistrer(paquet.expediteur, paquet.destinataire, paquet.compteur)
    return message.decode("utf-8")
