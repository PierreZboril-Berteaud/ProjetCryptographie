"""Échange de clés éphémères ECDHE (X25519) et dérivation HKDF-SHA256."""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

TAILLE_CLE_AES_256 = 32  # 256 bits


def generer_paire_ephemere() -> tuple[X25519PrivateKey, bytes]:
    """Génère une paire éphémère X25519 et renvoie (cle_privee, cle_publique_brute_32o)."""
    cle_privee = X25519PrivateKey.generate()
    cle_publique_octets = cle_privee.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return cle_privee, cle_publique_octets


def calculer_secret_partage(
    cle_privee_ephemere: X25519PrivateKey,
    cle_publique_pair_octets: bytes,
) -> bytes:
    """Calcule le secret partagé X25519 (32 octets) avec la clé publique du pair."""
    cle_publique_pair = X25519PublicKey.from_public_bytes(cle_publique_pair_octets)
    return cle_privee_ephemere.exchange(cle_publique_pair)


def deriver_cle_session(
    secret_partage: bytes,
    cle_pub_a: bytes,
    cle_pub_b: bytes,
    sel: bytes | None = None,
) -> bytearray:
    """Dérive une clé AES-256 dans un bytearray (effaçable en mémoire) via HKDF-SHA256.

    Les deux clés publiques sont triées pour que les deux pairs obtiennent
    exactement le même contexte `info` quel que soit l'initiateur.
    """
    cles_triees = sorted([cle_pub_a, cle_pub_b])
    info = b"messagerie-hybride-mode-b-v1|" + cles_triees[0] + cles_triees[1]

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=TAILLE_CLE_AES_256,
        salt=sel,
        info=info,
    )
    return bytearray(hkdf.derive(secret_partage))


def effacer_octets(buffer: bytearray | None) -> None:
    """Écrase un bytearray en mémoire avec des zéros."""
    if buffer is None:
        return
    for i in range(len(buffer)):
        buffer[i] = 0