"""Structure d'un message et fonctions d'encodage pour la signature."""

import base64
import json


class Paquet:
    """Les champs d'un message."""

    expediteur: str
    destinataire: str
    compteur: int
    horodatage: int
    nonce: bytes
    cle_session_chiffree: bytes
    texte_chiffre: bytes
    signature: bytes

    def __init__(self, expediteur, destinataire, compteur, horodatage, nonce, cle_session_chiffree, texte_chiffre, signature):
        self.expediteur = expediteur
        self.destinataire = destinataire
        self.compteur = compteur
        self.horodatage = horodatage
        self.nonce = nonce
        self.cle_session_chiffree = cle_session_chiffree
        self.texte_chiffre = texte_chiffre
        self.signature = signature

    def champs_signes(self) -> dict[str, int | str]:
        """Champs publics du paquet, inclus dans la signature."""

        return {"expediteur": self.expediteur,"destinataire": self.destinataire,"compteur": self.compteur,"horodatage": self.horodatage}

    def donnees_a_signer(self) -> bytes:
        """Inclut les metadonnees et le contenu chiffre dans la signature."""
        champs = self.champs_signes()
        champs.update({"nonce": _encoder_binaire(self.nonce),"cle_session_chiffree": _encoder_binaire(self.cle_session_chiffree),"texte_chiffre": _encoder_binaire(self.texte_chiffre)})
        return encoder_similaire(champs)

def encoder_similaire(champs: dict[str, int | str]) -> bytes:
    """Encode un dictionnaire avec un ordre et des espaces toujours identiques.
    très important lorsqu'on utilise les signatures, il faut que qu'il n'y ait aucune difference
    entre l'expedition et la reception"""
    return json.dumps(champs, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _encoder_binaire(valeur: bytes) -> str:
    return base64.b64encode(valeur).decode("ascii")
