"""
Chiffrement authentifie AES-GCM.

AES-GCM chiffre le message et detecte toute modification du texte chiffre.
"""

import secrets
import hashlib

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from src.config.config_securite import TAILLE_CLE_AES, TAILLE_NONCE, SCRYPT_MAXMEM

def generer_cle_aes() -> bytes:
    """Cree une cle AES de 256 bits avec le generateur aleatoire."""
    return AESGCM.generate_key(bit_length=TAILLE_CLE_AES * 8)


def chiffrer(cle, message, aad=None) -> tuple[bytes, bytes]:
    """Chiffre un message et renvoie le nonce et le texte chiffre avec son tag.
    aad permet d'ajouter des informations additionnelles pour l'authentification
    """
    nonce = secrets.token_bytes(TAILLE_NONCE)
    return chiffrer_avec_nonce(cle, message, nonce, aad)


def chiffrer_avec_nonce(cle, message, nonce, aad=None) -> tuple[bytes, bytes]:
    """Chiffre avec un nonce fourni et renvoie ce nonce avec le texte chiffre."""
    texte_chiffre = AESGCM(cle).encrypt(nonce, message, aad)
    return nonce, texte_chiffre


def dechiffrer(cle, nonce, texte_chiffre, aad=None) -> bytes:
    """Dechiffre un message; InvalidTag est leve si son authenticite echoue."""
    return AESGCM(cle).decrypt(nonce, texte_chiffre, aad)


def deriver_cle(mot_de_passe, sel, n, r, p):
    return hashlib.scrypt(
    password=mot_de_passe.encode("utf-8"), salt=sel,
    n=n,r=r,p=p,
    maxmem=SCRYPT_MAXMEM, dklen=TAILLE_CLE_AES
)
