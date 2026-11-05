"""
Chiffrement authentifie AES-GCM.

AES-GCM chiffre le message et detecte toute modification du texte chiffre.
"""

import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

TAILLE_CLE_AES = 32
TAILLE_NONCE = 12

def generer_cle_aes() -> bytes:
    """Cree une cle AES de 256 bits avec le generateur aleatoire."""
    return AESGCM.generate_key(bit_length=TAILLE_CLE_AES * 8)


def chiffrer(cle, message) -> tuple[bytes, bytes]:
    """Chiffre un message et renvoie le nonce et le texte chiffre avec son tag."""
    nonce = secrets.token_bytes(TAILLE_NONCE)
    texte_chiffre = AESGCM(cle).encrypt(nonce, message, None)
    return nonce, texte_chiffre


def dechiffrer(cle, nonce, texte_chiffre) -> bytes:
    """Dechiffre un message; InvalidTag est leve si son authenticite echoue."""
    return AESGCM(cle).decrypt(nonce, texte_chiffre, None)
