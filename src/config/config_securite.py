# Profils de sécurité disponibles

PROFILS_SECURITE = {
    0: {
        "nom": "Leger",
        "rsa_bits": 2048,
        "scrypt_n": 2**14,
        "scrypt_r": 8,
        "scrypt_p": 1,
    },

    1: {
        "nom": "Standard",
        "rsa_bits": 2048,
        "scrypt_n": 2**15,
        "scrypt_r": 8,
        "scrypt_p": 1,
    },

    2: {
        "nom": "Renforce",
        "rsa_bits": 3072,
        "scrypt_n": 2**16,
        "scrypt_r": 8,
        "scrypt_p": 1,
    },

    3: {
        "nom": "Maximum",
        "rsa_bits": 4096,
        "scrypt_n": 2**17,
        "scrypt_r": 8,
        "scrypt_p": 1,
    },
}


# Paramètres cryptographiques fixes

TAILLE_CLE_AES = 32
TAILLE_SEL = 16
TAILLE_NONCE = 12

MIN_CHAR_MDP = 2 #2 pour la demonstration mais 14 recommandé

# Mémoire maximale autorisée pour scrypt : 256 Mio
SCRYPT_MAXMEM = 2**28


def obtenir_profil(niveau):
    """Retourne le profil de sécurité correspondant au niveau choisi."""

    if niveau not in PROFILS_SECURITE:
        raise ValueError("Niveau de sécurité invalide (0 à 3).")

    return PROFILS_SECURITE[niveau]