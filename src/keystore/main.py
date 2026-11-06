from src.keystore.keystore import KeyStore
from src.crypto_core.rsa import generer_cle_rsa


if __name__ == "__main__":
    expediteur = input("Nom de l'expediteur: ").strip() or "sender"
    priv, pub = generer_cle_rsa()
    coffreFort = KeyStore(expediteur, priv, pub)