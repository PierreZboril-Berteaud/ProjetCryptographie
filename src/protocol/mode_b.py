"""Protocole Mode B : Forward Secrecy (ECDHE X25519 + RSA-PSS) et AES-256-GCM."""

from __future__ import annotations
from src.crypto_core.rsa import signer, verifier_signature

import base64
import json
import os
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.crypto_core.ecdhe import (
    calculer_secret_partage,
    deriver_cle_session,
    effacer_octets,
    generer_paire_ephemere,
)


@dataclass
class MessageHandshake:
    """Message d'établissement de session Mode B signé par RSA-PSS."""

    expediteur: str
    destinataire: str
    cle_pub_ecdhe: bytes
    horodatage: int
    signature: bytes

    def contenu_a_signer(self) -> bytes:
        return (
            f"HANDSHAKE-B|{self.expediteur}|{self.destinataire}|{self.horodatage}|".encode("utf-8")
            + self.cle_pub_ecdhe
        )

    def vers_octets(self) -> bytes:
        return json.dumps(
            {
                "mode": "B_HANDSHAKE",
                "expediteur": self.expediteur,
                "destinataire": self.destinataire,
                "cle_pub_ecdhe": base64.b64encode(self.cle_pub_ecdhe).decode("ascii"),
                "horodatage": self.horodatage,
                "signature": base64.b64encode(self.signature).decode("ascii"),
            }
        ).encode("utf-8")

    @classmethod
    def depuis_octets(cls, donnees: bytes) -> MessageHandshake:
        obj = json.loads(donnees.decode("utf-8"))
        return cls(
            expediteur=obj["expediteur"],
            destinataire=obj["destinataire"],
            cle_pub_ecdhe=base64.b64decode(obj["cle_pub_ecdhe"]),
            horodatage=int(obj["horodatage"]),
            signature=base64.b64decode(obj["signature"]),
        )


@dataclass
class PaquetModeB:
    """Paquet applicatif chiffré avec la clé de session dérivée d'ECDHE."""

    expediteur: str
    destinataire: str
    compteur: int
    horodatage: int
    nonce: bytes
    texte_chiffre: bytes  # Inclut le tag GCM (16 octets)

    def aad(self) -> bytes:
        return f"B|{self.expediteur}|{self.destinataire}|{self.compteur}|{self.horodatage}".encode(
            "utf-8"
        )

    def vers_octets(self) -> bytes:
        return json.dumps(
            {
                "mode": "B",
                "expediteur": self.expediteur,
                "destinataire": self.destinataire,
                "compteur": self.compteur,
                "horodatage": self.horodatage,
                "nonce": base64.b64encode(self.nonce).decode("ascii"),
                "texte_chiffre": base64.b64encode(self.texte_chiffre).decode("ascii"),
            }
        ).encode("utf-8")

    @classmethod
    def depuis_octets(cls, donnees: bytes) -> PaquetModeB:
        obj = json.loads(donnees.decode("utf-8"))
        return cls(
            expediteur=obj["expediteur"],
            destinataire=obj["destinataire"],
            compteur=int(obj["compteur"]),
            horodatage=int(obj["horodatage"]),
            nonce=base64.b64decode(obj["nonce"]),
            texte_chiffre=base64.b64decode(obj["texte_chiffre"]),
        )


class SessionModeB:
    """Gère le cycle de vie complet d'une session Mode B (handshake, messages, destruction)."""

    def __init__(self, moi: str, pair: str) -> None:
        self.moi = moi
        self.pair = pair
        self._cle_privee_ephemere = None
        self._cle_pub_ephemere: bytes | None = None
        self._cle_session: bytearray | None = None
        self._compteur_envoi = 0
        self._dernier_compteur_recu = 0
        self._nonces_vus: set[bytes] = set()
        self._fermee = False

    @property
    def est_active(self) -> bool:
        return not self._fermee and self._cle_session is not None

    def initier_handshake(self, cle_privee_rsa) -> tuple[MessageHandshake, dict[str, float | int]]:
        """Génère la clé éphémère X25519 et la signe avec la clé d'identité RSA-PSS."""
        if self._fermee:
            raise RuntimeError("Session fermée : créez une nouvelle SessionModeB.")

        t0 = time.perf_counter()
        self._cle_privee_ephemere, self._cle_pub_ephemere = generer_paire_ephemere()
        t_ecdhe = (time.perf_counter() - t0) * 1000

        horodatage = int(time.time())
        brouillon = MessageHandshake(
            expediteur=self.moi,
            destinataire=self.pair,
            cle_pub_ecdhe=self._cle_pub_ephemere,
            horodatage=horodatage,
            signature=b"",
        )

        t1 = time.perf_counter()
        brouillon.signature = signer(cle_privee_rsa, brouillon.contenu_a_signer())
        t_sig = (time.perf_counter() - t1) * 1000

        metriques = {
            "etape": "handshake_envoi",
            "temps_ecdhe_ms": round(t_ecdhe, 4),
            "temps_signature_ms": round(t_sig, 4),
            "taille_paquet_octets": len(brouillon.vers_octets()),
        }
        return brouillon, metriques

    def finaliser_handshake(
        self,
        handshake_recu: MessageHandshake,
        cle_publique_rsa_pair,
    ) -> dict[str, float | int]:
        """Vérifie la signature RSA-PSS du pair, dérive la clé de session et détruit la clé privée éphémère."""
        if self._cle_privee_ephemere is None or self._cle_pub_ephemere is None:
            raise RuntimeError("Appelez initier_handshake() avant finaliser_handshake().")
        if handshake_recu.expediteur != self.pair or handshake_recu.destinataire != self.moi:
            raise ValueError("Identités incohérentes dans le handshake Mode B.")

        t0 = time.perf_counter()
        valide = verifier_signature(
            cle_publique_rsa_pair,
            handshake_recu.signature,
            handshake_recu.contenu_a_signer(),
        )
        t_verif = (time.perf_counter() - t0) * 1000
        if not valide:
            raise ValueError("Signature RSA-PSS invalide sur le handshake ECDHE.")

        t1 = time.perf_counter()
        secret = calculer_secret_partage(
            self._cle_privee_ephemere,
            handshake_recu.cle_pub_ecdhe,
        )
        self._cle_session = deriver_cle_session(
            secret,
            self._cle_pub_ephemere,
            handshake_recu.cle_pub_ecdhe,
        )
        # Destruction immédiate de la clé privée éphémère dès la dérivation terminée
        self._cle_privee_ephemere = None
        t_ecdhe = (time.perf_counter() - t1) * 1000

        return {
            "etape": "handshake_reception",
            "temps_verification_ms": round(t_verif, 4),
            "temps_ecdhe_ms": round(t_ecdhe, 4),
            "taille_paquet_octets": len(handshake_recu.vers_octets()),
        }

    def chiffrer_message(self, texte: str) -> tuple[PaquetModeB, dict[str, float | int]]:
        """Chiffre un message en AES-256-GCM avec la clé de session éphémère."""
        if not self.est_active or self._cle_session is None:
            raise RuntimeError("Session Mode B inactive ou déjà fermée.")

        self._compteur_envoi += 1
        horodatage = int(time.time())
        nonce = os.urandom(12)
        paquet_temp = PaquetModeB(
            expediteur=self.moi,
            destinataire=self.pair,
            compteur=self._compteur_envoi,
            horodatage=horodatage,
            nonce=nonce,
            texte_chiffre=b"",
        )

        t0 = time.perf_counter()
        aesgcm = AESGCM(bytes(self._cle_session))
        paquet_temp.texte_chiffre = aesgcm.encrypt(
            nonce,
            texte.encode("utf-8"),
            paquet_temp.aad(),
        )
        t_aes = (time.perf_counter() - t0) * 1000

        metriques = {
            "etape": "message_envoi",
            "temps_aes_ms": round(t_aes, 4),
            "temps_signature_ms": 0.0,  # En Mode B, RSA-PSS est exécuté au handshake
            "temps_verification_ms": 0.0,
            "taille_paquet_octets": len(paquet_temp.vers_octets()),
        }
        return paquet_temp, metriques

    def dechiffrer_message(self, paquet: PaquetModeB) -> tuple[str, dict[str, float | int]]:
        """Contrôle l'anti-rejeu et déchiffre un paquet Mode B avec vérification AAD."""
        if not self.est_active or self._cle_session is None:
            raise RuntimeError("Session Mode B inactive ou déjà fermée.")
        if paquet.expediteur != self.pair or paquet.destinataire != self.moi:
            raise ValueError("Paquet non destiné à cette session.")
        if paquet.compteur <= self._dernier_compteur_recu or paquet.nonce in self._nonces_vus:
            raise ValueError("Attaque par rejeu détectée (compteur ou nonce déjà vu).")

        t0 = time.perf_counter()
        aesgcm = AESGCM(bytes(self._cle_session))
        clair = aesgcm.decrypt(paquet.nonce, paquet.texte_chiffre, paquet.aad())
        t_aes = (time.perf_counter() - t0) * 1000

        self._dernier_compteur_recu = paquet.compteur
        self._nonces_vus.add(paquet.nonce)

        metriques = {
            "etape": "message_reception",
            "temps_aes_ms": round(t_aes, 4),
            "temps_signature_ms": 0.0,
            "temps_verification_ms": 0.0,
            "taille_paquet_octets": len(paquet.vers_octets()),
        }
        return clair.decode("utf-8"), metriques

    def fermer_session(self) -> None:
        """Détruit explicitement la clé de session et toute clé éphémère restante."""
        effacer_octets(self._cle_session)
        self._cle_session = None
        self._cle_privee_ephemere = None
        self._cle_pub_ephemere = None
        self._nonces_vus.clear()
        self._fermee = True