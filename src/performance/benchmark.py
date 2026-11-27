"""Script de benchmark hors reseau comparant RSA-2048/3072/4096 et Mode A vs Mode B."""

from __future__ import annotations

import argparse
import json
import math
import os
import statistics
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
from src.network.network_utils import paquet_vers_dict
from src.protocol.mode_b import MessageHandshake, PaquetModeB, SessionModeB
from src.protocol.packet import Paquet
from src.protocol.replay import ProtectionRejeu

DOSSIER_SORTIE = os.path.join("docs", "benchmarks")


@dataclass
class ResultatBenchmark:
    label: str
    mode: str
    taille_rsa: int
    keygen_ms: float
    aes_ms: float
    echange_cle_ms: float
    signature_ms: float
    verification_ms: float
    latence_moy_ms: float
    latence_med_ms: float
    latence_p95_ms: float
    taille_paquet_octets: float
    handshake_ms: float = 0.0
    handshake_octets: int = 0


def entier_positif(valeur: str) -> int:
    """Lit un paramètre entier qui doit être supérieur à zéro."""
    try:
        nombre = int(valeur)
    except ValueError as erreur:
        raise argparse.ArgumentTypeError("Entrez un entier positif.") from erreur
    if nombre <= 0:
        raise argparse.ArgumentTypeError("La valeur doit être supérieure à zéro.")
    return nombre


def _percentile(valeurs: list[float], p: float) -> float:
    if not valeurs:
        return 0.0
    triees = sorted(valeurs)
    idx = min(len(triees) - 1, max(0, math.ceil(p * len(triees)) - 1))
    return triees[idx]


def _taille_fil_mode_a(paquet: Paquet, req_id: int) -> int:
    """Taille de la requête JSON/Base64 utilisée par le benchmark réseau."""
    contenu = paquet_vers_dict(paquet)
    contenu.update({"type": "A_MSG", "req_id": req_id})
    return len(json.dumps(contenu, ensure_ascii=False).encode("utf-8") + b"\n")


def _taille_fil_mode_b(paquet_octets: bytes, type_message: str, req_id: int) -> int:
    """Ajoute l'enveloppe de transport à un paquet sérialisé du mode B."""
    contenu = json.loads(paquet_octets.decode("utf-8"))
    contenu.pop("mode", None)
    contenu.update({"type": type_message, "req_id": req_id})
    return len(json.dumps(contenu, ensure_ascii=False).encode("utf-8") + b"\n")


def mesurer_mode_a(taille_rsa: int, nb_messages: int, message: str) -> ResultatBenchmark:
    """Mesure le cout cryptographique par message (envoi + reception) en Mode A."""
    t_kg = time.perf_counter()
    alice_priv, alice_pub = generer_cle_rsa(taille_rsa)
    bob_priv, bob_pub = generer_cle_rsa(taille_rsa)
    keygen_ms = (time.perf_counter() - t_kg) * 1000

    protection = ProtectionRejeu()
    temps_aes: list[float] = []
    temps_oaep: list[float] = []
    temps_sig: list[float] = []
    temps_verif: list[float] = []
    latences: list[float] = []
    tailles: list[int] = []

    for compteur in range(1, nb_messages + 1):
        horodatage = int(time.time())

        t0 = time.perf_counter()
        cle_session = generer_cle_aes()
        nonce, texte_chiffre = chiffrer(cle_session, message.encode("utf-8"))
        t_aes_env = (time.perf_counter() - t0) * 1000

        t1 = time.perf_counter()
        cle_chiffree = chiffrer_cle(bob_pub, cle_session)
        t_oaep_env = (time.perf_counter() - t1) * 1000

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

        t2 = time.perf_counter()
        sig = signer(alice_priv, paquet_sans_sig.donnees_a_signer())
        t_sig = (time.perf_counter() - t2) * 1000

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
        tailles.append(_taille_fil_mode_a(paquet, compteur))

        t3 = time.perf_counter()
        ok = verifier_signature(alice_pub, paquet.signature, paquet.donnees_a_signer())
        t_verif = (time.perf_counter() - t3) * 1000
        if not ok:
            raise ValueError("Signature Mode A invalide pendant le benchmark.")

        protection.verifier(paquet.expediteur, paquet.destinataire, paquet.compteur)

        t4 = time.perf_counter()
        cle_recuperee = dechiffrer_cle(bob_priv, paquet.cle_session_chiffree)
        t_oaep_rec = (time.perf_counter() - t4) * 1000

        t5 = time.perf_counter()
        _ = dechiffrer(cle_recuperee, paquet.nonce, paquet.texte_chiffre)
        t_aes_rec = (time.perf_counter() - t5) * 1000

        protection.enregistrer(paquet.expediteur, paquet.destinataire, paquet.compteur)

        aes_msg = t_aes_env + t_aes_rec
        oaep_msg = t_oaep_env + t_oaep_rec
        temps_aes.append(aes_msg)
        temps_oaep.append(oaep_msg)
        temps_sig.append(t_sig)
        temps_verif.append(t_verif)
        latences.append(aes_msg + oaep_msg + t_sig + t_verif)

    return ResultatBenchmark(
        label=f"Mode A\nRSA-{taille_rsa}",
        mode="A",
        taille_rsa=taille_rsa,
        keygen_ms=round(keygen_ms, 2),
        aes_ms=statistics.mean(temps_aes),
        echange_cle_ms=statistics.mean(temps_oaep),
        signature_ms=statistics.mean(temps_sig),
        verification_ms=statistics.mean(temps_verif),
        latence_moy_ms=statistics.mean(latences),
        latence_med_ms=statistics.median(latences),
        latence_p95_ms=_percentile(latences, 0.95),
        taille_paquet_octets=statistics.mean(tailles),
    )


def mesurer_mode_b(taille_rsa: int, nb_messages: int, message: str) -> ResultatBenchmark:
    """Mesure le handshake Mode B (separe) puis le cout recurrent par message."""
    t_kg = time.perf_counter()
    alice_priv, alice_pub = generer_cle_rsa(taille_rsa)
    bob_priv, bob_pub = generer_cle_rsa(taille_rsa)
    keygen_ms = (time.perf_counter() - t_kg) * 1000

    alice = SessionModeB("Alice", "Bob")
    bob = SessionModeB("Bob", "Alice")

    # 1. Handshake initial (rapporte separement, non dilue dans la moyenne par message)
    hs_a, m_a_init = alice.initier_handshake(alice_priv)
    hs_b, m_b_init = bob.initier_handshake(bob_priv)
    octets_hs_a = hs_a.vers_octets()
    octets_hs_b = hs_b.vers_octets()

    m_b_fin = bob.finaliser_handshake(MessageHandshake.depuis_octets(octets_hs_a), alice_pub)
    m_a_fin = alice.finaliser_handshake(MessageHandshake.depuis_octets(octets_hs_b), bob_pub)

    handshake_ms = (
        float(m_a_init["temps_ecdhe_ms"])
        + float(m_b_init["temps_ecdhe_ms"])
        + float(m_a_fin["temps_ecdhe_ms"])
        + float(m_b_fin["temps_ecdhe_ms"])
        + float(m_a_init["temps_signature_ms"])
        + float(m_b_init["temps_signature_ms"])
        + float(m_a_fin["temps_verification_ms"])
        + float(m_b_fin["temps_verification_ms"])
    )
    handshake_octets = _taille_fil_mode_b(
        octets_hs_a, "B_HANDSHAKE", 0
    ) + _taille_fil_mode_b(octets_hs_b, "B_HANDSHAKE", 0)

    # 2. Cout recurrent par message (AES-256-GCM uniquement)
    latences: list[float] = []
    tailles: list[int] = []
    for _ in range(nb_messages):
        paquet, m_env = alice.chiffrer_message(message)
        octets_msg = paquet.vers_octets()
        _, m_rec = bob.dechiffrer_message(PaquetModeB.depuis_octets(octets_msg))

        latences.append(float(m_env["temps_aes_ms"]) + float(m_rec["temps_aes_ms"]))
        tailles.append(_taille_fil_mode_b(octets_msg, "B_MSG", paquet.compteur))

    alice.fermer_session()
    bob.fermer_session()

    return ResultatBenchmark(
        label=f"Mode B\nRSA-{taille_rsa}",
        mode="B",
        taille_rsa=taille_rsa,
        keygen_ms=round(keygen_ms, 2),
        aes_ms=statistics.mean(latences),
        echange_cle_ms=0.0,
        signature_ms=0.0,
        verification_ms=0.0,
        latence_moy_ms=statistics.mean(latences),
        latence_med_ms=statistics.median(latences),
        latence_p95_ms=_percentile(latences, 0.95),
        taille_paquet_octets=statistics.mean(tailles),
        handshake_ms=handshake_ms,
        handshake_octets=handshake_octets,
    )


def generer_graphiques(
    resultats: list[ResultatBenchmark],
    taille_msg: int,
    dossier: str = DOSSIER_SORTIE,
) -> None:
    os.makedirs(dossier, exist_ok=True)
    labels = [r.label for r in resultats]
    couleurs = ["#4C78A8" if r.mode == "A" else "#54A24B" for r in resultats]

    # 1. Latence par message (moyenne, mediane, p95) + annotation handshake B
    fig, ax = plt.subplots(figsize=(9.5, 5.0))
    x = list(range(len(resultats)))
    w = 0.25
    ax.bar([i - w for i in x], [r.latence_moy_ms for r in resultats], width=w, label="Moyenne", color="#4C78A8")
    ax.bar(x, [r.latence_med_ms for r in resultats], width=w, label="Médiane", color="#54A24B")
    ax.bar([i + w for i in x], [r.latence_p95_ms for r in resultats], width=w, label="p95", color="#E45756")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Temps crypto par message (ms)")
    ax.set_title(f"Coût récurrent par message hors réseau ({taille_msg} o — handshake B séparé)")
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(os.path.join(dossier, "01_latence_par_message.png"), dpi=150)
    plt.close(fig)

    # 2. Taille comparable des paquets (JSON/Base64 + '\n') + handshake B separe
    fig, ax = plt.subplots(figsize=(9.5, 5.0))
    tailles = [r.taille_paquet_octets for r in resultats]
    barres = ax.bar(labels, tailles, color=couleurs)
    ax.set_title(f"Taille de la requête JSON/Base64 ({taille_msg} o)")
    ax.set_ylabel("Taille de la trame applicative (octets)")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    for barre, r in zip(barres, resultats):
        texte = f"{int(r.taille_paquet_octets)} o"
        if r.mode == "B":
            texte += f"\n(HS: {r.handshake_octets} o)"
        ax.text(barre.get_x() + barre.get_width() / 2, barre.get_height(), texte, ha="center", va="bottom", fontsize=8)
    fig.tight_layout()
    fig.savefig(os.path.join(dossier, "02_taille_paquets.png"), dpi=150)
    plt.close(fig)

    # 3. Coût cryptographique récurrent; le handshake est montré séparément.
    fig, ax = plt.subplots(figsize=(9.5, 5.0))
    aes = [r.aes_ms for r in resultats]
    cle = [r.echange_cle_ms for r in resultats]
    sig = [r.signature_ms for r in resultats]
    ver = [r.verification_ms for r in resultats]
    b1 = [a + c for a, c in zip(aes, cle)]
    b2 = [x + s for x, s in zip(b1, sig)]

    ax.bar(labels, aes, label="AES-256-GCM (par msg)", color="#4C78A8")
    ax.bar(labels, cle, bottom=aes, label="RSA-OAEP (par msg)", color="#F58518")
    ax.bar(labels, sig, bottom=b1, label="Signature RSA-PSS (par msg)", color="#E45756")
    ax.bar(labels, ver, bottom=b2, label="Vérification RSA-PSS (par msg)", color="#72B7B2")

    ax.set_title("Coût cryptographique récurrent par message (handshake exclu)")
    ax.set_ylabel("Temps moyen (ms)")
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(os.path.join(dossier, "03_cout_cryptographique.png"), dpi=150)
    plt.close(fig)

    # Le handshake a lieu une fois par session, donc il ne se mélange pas au coût par message.
    resultats_b = [r for r in resultats if r.mode == "B"]
    if resultats_b:
        fig, ax = plt.subplots(figsize=(8, 4.8))
        labels_b = [f"RSA-{r.taille_rsa}" for r in resultats_b]
        valeurs = [r.handshake_ms for r in resultats_b]
        barres = ax.bar(labels_b, valeurs, color="#B279A2")
        ax.set_title("Coût cryptographique du handshake Mode B (une fois par session)")
        ax.set_ylabel("Temps (ms)")
        ax.grid(axis="y", linestyle="--", alpha=0.4)
        for barre, valeur in zip(barres, valeurs):
            ax.text(
                barre.get_x() + barre.get_width() / 2,
                valeur,
                f"{valeur:.2f} ms",
                ha="center",
                va="bottom",
                fontsize=9,
            )
        fig.tight_layout()
        fig.savefig(os.path.join(dossier, "04_handshake_mode_b.png"), dpi=150)
        plt.close(fig)


def afficher_tableau(resultats: list[ResultatBenchmark], nb_messages: int, taille_msg: int) -> None:
    print(f"\n=== Benchmark hors reseau ({nb_messages} messages de {taille_msg} o / config) ===")
    print(
        f"{'Config':<16} | {'Keygen':>8} | {'HS(ms)':>7} | {'HS(o)':>6} | "
        f"{'Moy(ms)':>8} | {'Med(ms)':>8} | {'p95(ms)':>8} | {'Req(o)':>7}"
    )
    print("-" * 92)
    for r in resultats:
        nom = f"Mode {r.mode} RSA-{r.taille_rsa}"
        print(
            f"{nom:<16} | {r.keygen_ms:>8.1f} | {r.handshake_ms:>7.2f} | {r.handshake_octets:>6} | "
            f"{r.latence_moy_ms:>8.3f} | {r.latence_med_ms:>8.3f} | {r.latence_p95_ms:>8.3f} | "
            f"{r.taille_paquet_octets:>7.0f}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark crypto hors reseau (Mode A vs Mode B)")
    parser.add_argument("--rsa", nargs="+", type=int, choices=[2048, 3072, 4096], default=[2048, 3072, 4096])
    parser.add_argument("--nb-messages", type=entier_positif, default=100)
    parser.add_argument("--taille-msg", type=entier_positif, default=128)
    args = parser.parse_args()

    message = "M" * args.taille_msg
    resultats = [
        *[mesurer_mode_a(t, args.nb_messages, message) for t in args.rsa],
        *[mesurer_mode_b(t, args.nb_messages, message) for t in args.rsa],
    ]
    afficher_tableau(resultats, args.nb_messages, args.taille_msg)
    generer_graphiques(resultats, args.taille_msg)
    print(f"\nGraphiques enregistres dans : {DOSSIER_SORTIE}/")


if __name__ == "__main__":
    main()