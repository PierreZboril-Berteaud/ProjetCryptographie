"""Script de benchmark comparant RSA-2048 vs RSA-4096 et Mode A vs Mode B."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from src.crypto_core.aes import chiffrer, dechiffrer, generer_cle_aes
from src.crypto_core.rsa import (
    chiffrer_cle,
    dechiffrer_cle,
    generer_cle_rsa,
    signer,
    verifier_signature,
)
from src.protocol.mode_b import MessageHandshake, PaquetModeB, SessionModeB
from src.protocol.packet import Paquet
from src.protocol.replay import ProtectionRejeu

DOSSIER_SORTIE = os.path.join("docs", "benchmarks")
NB_MESSAGES = 30
MESSAGE_TEST = "Message de test pour mesurer la latence, la taille et le cout cryptographique."


@dataclass
class ResultatBenchmark:
    label: str
    mode: str
    taille_rsa: int
    aes_ms: float
    echange_cle_ms: float
    signature_ms: float
    verification_ms: float
    latence_totale_ms: float
    taille_paquet_octets: float
    taille_handshake_octets: float = 0.0


def _taille_paquet_mode_a(paquet: Paquet) -> int:
    if hasattr(paquet, "vers_octets"):
        return len(paquet.vers_octets())
    return len(paquet.donnees_a_signer()) + len(paquet.signature)


def mesurer_mode_a(taille_rsa: int, nb_messages: int = NB_MESSAGES) -> ResultatBenchmark:
    """Mesure le coût complet (envoi + réception) par message en Mode A."""
    alice_priv, alice_pub = generer_cle_rsa(taille_rsa)
    bob_priv, bob_pub = generer_cle_rsa(taille_rsa)
    protection = ProtectionRejeu()

    total_aes = 0.0
    total_rsa_oaep = 0.0
    total_sig = 0.0
    total_verif = 0.0
    total_taille = 0

    for compteur in range(1, nb_messages + 1):
        horodatage = int(time.time())

        # Envoi : AES-GCM
        t0 = time.perf_counter()
        cle_session = generer_cle_aes()
        nonce, texte_chiffre = chiffrer(cle_session, MESSAGE_TEST.encode("utf-8"))
        total_aes += (time.perf_counter() - t0) * 1000

        # Envoi : RSA-OAEP
        t1 = time.perf_counter()
        cle_chiffree = chiffrer_cle(bob_pub, cle_session)
        total_rsa_oaep += (time.perf_counter() - t1) * 1000

        paquet_sans_sig = Paquet(
            expediteur="Alice",
            destinataire="Bob",
            compteur=compteur,
            horodatage=horodatage,
            nonce=nonce,
            cle_session_chiffree=cle_chiffree,
            texte_chiffre=texte_chiffre,
            signature=b"",
        )

        # Envoi : Signature RSA-PSS
        t2 = time.perf_counter()
        sig = signer(alice_priv, paquet_sans_sig.donnees_a_signer())
        total_sig += (time.perf_counter() - t2) * 1000

        paquet = Paquet(
            expediteur="Alice",
            destinataire="Bob",
            compteur=compteur,
            horodatage=horodatage,
            nonce=nonce,
            cle_session_chiffree=cle_chiffree,
            texte_chiffre=texte_chiffre,
            signature=sig,
        )
        total_taille += _taille_paquet_mode_a(paquet)

        # Réception : Vérification RSA-PSS
        t3 = time.perf_counter()
        ok = verifier_signature(alice_pub, paquet.signature, paquet.donnees_a_signer())
        total_verif += (time.perf_counter() - t3) * 1000
        if not ok:
            raise ValueError("Signature Mode A invalide pendant le benchmark.")

        protection.verifier(paquet.expediteur, paquet.destinataire, paquet.compteur)

        # Réception : Déchiffrement RSA-OAEP
        t4 = time.perf_counter()
        cle_recuperee = dechiffrer_cle(bob_priv, paquet.cle_session_chiffree)
        total_rsa_oaep += (time.perf_counter() - t4) * 1000

        # Réception : Déchiffrement AES-GCM
        t5 = time.perf_counter()
        _ = dechiffrer(cle_recuperee, paquet.nonce, paquet.texte_chiffre)
        total_aes += (time.perf_counter() - t5) * 1000

        protection.enregistrer(paquet.expediteur, paquet.destinataire, paquet.compteur)

    aes_moy = total_aes / nb_messages
    cle_moy = total_rsa_oaep / nb_messages
    sig_moy = total_sig / nb_messages
    verif_moy = total_verif / nb_messages

    return ResultatBenchmark(
        label=f"Mode A\nRSA-{taille_rsa}",
        mode="A",
        taille_rsa=taille_rsa,
        aes_ms=aes_moy,
        echange_cle_ms=cle_moy,
        signature_ms=sig_moy,
        verification_ms=verif_moy,
        latence_totale_ms=aes_moy + cle_moy + sig_moy + verif_moy,
        taille_paquet_octets=total_taille / nb_messages,
    )


def mesurer_mode_b(taille_rsa: int, nb_messages: int = NB_MESSAGES) -> ResultatBenchmark:
    """Mesure le handshake + les échanges Mode B (coût du handshake amorti sur N messages)."""
    alice_priv, alice_pub = generer_cle_rsa(taille_rsa)
    bob_priv, bob_pub = generer_cle_rsa(taille_rsa)

    alice = SessionModeB("Alice", "Bob")
    bob = SessionModeB("Bob", "Alice")

    # Handshake mutuel (exécuté une seule fois par session)
    hs_a, m_a_init = alice.initier_handshake(alice_priv)
    hs_b, m_b_init = bob.initier_handshake(bob_priv)

    m_b_fin = bob.finaliser_handshake(MessageHandshake.depuis_octets(hs_a.vers_octets()), alice_pub)
    m_a_fin = alice.finaliser_handshake(MessageHandshake.depuis_octets(hs_b.vers_octets()), bob_pub)

    hs_ecdhe_total = (
        float(m_a_init["temps_ecdhe_ms"])
        + float(m_b_init["temps_ecdhe_ms"])
        + float(m_a_fin["temps_ecdhe_ms"])
        + float(m_b_fin["temps_ecdhe_ms"])
    )
    hs_sig_total = float(m_a_init["temps_signature_ms"]) + float(m_b_init["temps_signature_ms"])
    hs_verif_total = float(m_a_fin["temps_verification_ms"]) + float(m_b_fin["temps_verification_ms"])
    taille_hs = int(m_a_init["taille_paquet_octets"]) + int(m_b_init["taille_paquet_octets"])

    total_aes = 0.0
    total_taille = 0

    for _ in range(nb_messages):
        paquet, m_env = alice.chiffrer_message(MESSAGE_TEST)
        paquet_recu = PaquetModeB.depuis_octets(paquet.vers_octets())
        _, m_rec = bob.dechiffrer_message(paquet_recu)

        total_aes += float(m_env["temps_aes_ms"]) + float(m_rec["temps_aes_ms"])
        total_taille += int(m_env["taille_paquet_octets"])

    alice.fermer_session()
    bob.fermer_session()

    aes_moy = total_aes / nb_messages
    ecdhe_amorti = hs_ecdhe_total / nb_messages
    sig_amorti = hs_sig_total / nb_messages
    verif_amorti = hs_verif_total / nb_messages

    return ResultatBenchmark(
        label=f"Mode B\nRSA-{taille_rsa}",
        mode="B",
        taille_rsa=taille_rsa,
        aes_ms=aes_moy,
        echange_cle_ms=ecdhe_amorti,
        signature_ms=sig_amorti,
        verification_ms=verif_amorti,
        latence_totale_ms=aes_moy + ecdhe_amorti + sig_amorti + verif_amorti,
        taille_paquet_octets=total_taille / nb_messages,
        taille_handshake_octets=taille_hs,
    )


def generer_graphiques(resultats: list[ResultatBenchmark], dossier: str = DOSSIER_SORTIE) -> None:
    os.makedirs(dossier, exist_ok=True)
    labels = [r.label for r in resultats]
    couleurs = ["#4C78A8", "#1F4E79", "#54A24B", "#2E6B27"]

    # 1. Latence moyenne par message (ms)
    fig, ax = plt.subplots(figsize=(8, 4.8))
    valeurs = [r.latence_totale_ms for r in resultats]
    barres = ax.bar(labels, valeurs, color=couleurs)
    ax.set_title(f"Latence moyenne par message (amortie sur {NB_MESSAGES} messages)")
    ax.set_ylabel("Temps (ms)")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    for barre, val in zip(barres, valeurs):
        ax.text(barre.get_x() + barre.get_width() / 2, val, f"{val:.2f} ms", ha="center", va="bottom", fontsize=9)
    fig.tight_layout()
    fig.savefig(os.path.join(dossier, "01_latence_par_message.png"), dpi=150)
    plt.close(fig)

    # 2. Taille moyenne des paquets (octets)
    fig, ax = plt.subplots(figsize=(8, 4.8))
    tailles = [r.taille_paquet_octets for r in resultats]
    barres = ax.bar(labels, tailles, color=couleurs)
    ax.set_title("Taille moyenne d'un paquet applicatif (Mode A vs Mode B)")
    ax.set_ylabel("Taille (octets)")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    for barre, val in zip(barres, tailles):
        ax.text(barre.get_x() + barre.get_width() / 2, val, f"{int(val)} o", ha="center", va="bottom", fontsize=9)
    fig.tight_layout()
    fig.savefig(os.path.join(dossier, "02_taille_paquets.png"), dpi=150)
    plt.close(fig)

    # 3. Coût cryptographique détaillé (barres empilées)
    fig, ax = plt.subplots(figsize=(8.5, 5.0))
    aes = [r.aes_ms for r in resultats]
    cle = [r.echange_cle_ms for r in resultats]
    sig = [r.signature_ms for r in resultats]
    ver = [r.verification_ms for r in resultats]

    b1 = [a + c for a, c in zip(aes, cle)]
    b2 = [x + s for x, s in zip(b1, sig)]

    ax.bar(labels, aes, label="AES-256-GCM", color="#4C78A8")
    ax.bar(labels, cle, bottom=aes, label="Échange de clé (RSA-OAEP / ECDHE)", color="#F58518")
    ax.bar(labels, sig, bottom=b1, label="Signature RSA-PSS", color="#E45756")
    ax.bar(labels, ver, bottom=b2, label="Vérification RSA-PSS", color="#72B7B2")

    ax.set_title(f"Décomposition du coût cryptographique par message ({NB_MESSAGES} messages)")
    ax.set_ylabel("Temps moyen (ms)")
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(os.path.join(dossier, "03_cout_cryptographique.png"), dpi=150)
    plt.close(fig)


def afficher_tableau(resultats: list[ResultatBenchmark]) -> None:
    print(f"\n=== Résultats benchmark ({NB_MESSAGES} messages / configuration) ===")
    print(f"{'Config':<18} | {'AES (ms)':>8} | {'Clé (ms)':>8} | {'Sig (ms)':>8} | {'Vérif (ms)':>10} | {'Total (ms)':>10} | {'Paquet (o)':>10}")
    print("-" * 88)
    for r in resultats:
        nom = f"Mode {r.mode} RSA-{r.taille_rsa}"
        print(
            f"{nom:<18} | {r.aes_ms:8.3f} | {r.echange_cle_ms:8.3f} | "
            f"{r.signature_ms:8.3f} | {r.verification_ms:10.3f} | "
            f"{r.latence_totale_ms:10.3f} | {r.taille_paquet_octets:10.1f}"
        )


def main() -> None:
    print("Lancement du benchmark (Mode A vs Mode B, RSA-2048 vs RSA-4096)...")
    resultats = [
        mesurer_mode_a(2048),
        mesurer_mode_a(4096),
        mesurer_mode_b(2048),
        mesurer_mode_b(4096),
    ]
    afficher_tableau(resultats)
    generer_graphiques(resultats)
    print(f"\nGraphiques enregistrés dans : {DOSSIER_SORTIE}/")


if __name__ == "__main__":
    main()