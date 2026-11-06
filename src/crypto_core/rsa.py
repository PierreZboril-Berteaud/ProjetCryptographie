"""Fonctions RSA pour chiffrer une cle et signer un paquet."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def generer_cle_rsa(taille=2048) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """Cree une paire RSA de 2048 bits."""
    cle_privee = rsa.generate_private_key(public_exponent=65537, key_size=taille)
    return cle_privee, cle_privee.public_key()


def chiffrer_cle(cle_publique, cle) -> bytes:
    """Protege la cle AES avec RSA-OAEP, 
    OAEP ajoute de l'aléatoire et securise encore plus le chiffrement RSA
    """
    pad = padding.MGF1(hashes.SHA256())
    oaep = padding.OAEP(mgf=pad, algorithm=hashes.SHA256(), label=None)
    cle_chiffre = cle_publique.encrypt(cle, oaep)
    return cle_chiffre


def dechiffrer_cle(cle_privee, cle_chiffree) -> bytes:
    """Retrouve la cle AES avec la cle privee RSA."""
    pad = padding.MGF1(hashes.SHA256())
    oaep = padding.OAEP(mgf=pad, algorithm=hashes.SHA256(), label=None)
    cle_dechiffre = cle_privee.decrypt(cle_chiffree, oaep)
    return cle_dechiffre

def signer(cle_privee, contenu) -> bytes:
    """Signe le paquet avec RSA-PSS et SHA-256.
    PSS permet de rendre les signatures RSA plus sûres 
    """
    pad = padding.MGF1(hashes.SHA256())
    pss = padding.PSS(mgf=pad, salt_length=padding.PSS.MAX_LENGTH)
    cle_priv_sign = cle_privee.sign(contenu, pss, hashes.SHA256())

    return cle_priv_sign


def verifier_signature( cle_publique, signature, contenu) -> bool:
    """Verifie la signature; retourne False si elle ne correspond pas."""
    pad = padding.MGF1(hashes.SHA256())
    pss = padding.PSS(pad, salt_length=padding.PSS.MAX_LENGTH)
    
    try:
        cle_publique.verify(signature, contenu, pss, hashes.SHA256())
    except InvalidSignature:
        return False
    return True

#export clé privé
def export_pem(cle_prive):
    cle_priv_pem = cle_prive.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    return cle_priv_pem


# Exportation de la clé publique
def export_pem_public(cle_pub):
    cle_pub_pem = cle_pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return cle_pub_pem


def charger_cle_privee(pem):
    return serialization.load_pem_private_key( pem, password=None)


def verifier_correspondance_cles(cle_privee, cle_publique):
    """Verifie que la cle publique correspond a la cle privee."""
    publique_associee = cle_privee.public_key()
    return (publique_associee.public_numbers() == cle_publique.public_numbers())