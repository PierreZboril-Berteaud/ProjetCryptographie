"""Benchmark local Alice -> Mallory -> Bob, avec accusé de réception.

Mesure sur de vrais sockets TCP (127.0.0.1) avec le meme format JSON/Base64 + '\\n'
que src/network/network_utils.py :
- Mode A (RSA-OAEP + AES-GCM + RSA-PSS) vs Mode B (ECDHE X25519 + RSA-PSS + AES-GCM)
- Tailles RSA : 2048, 3072, 4096 bits
- Tailles de message variables (ex. 64 o, 1 Ko, 16 Ko)
- Transport : connexion TCP persistante vs nouvelle connexion TCP par message
- Mesures : latence applicative, temps crypto, trames relayées et handshake B.
"""

from __future__ import annotations

import argparse
import base64
import csv
import json
import math
import os
import socket
import statistics
import threading
import time
from dataclasses import asdict, dataclass

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from src.crypto_core.rsa import generer_cle_rsa
from src.network.network_utils import paquet_vers_dict
from src.protocol.mode_a import (
    creer_message_avec_metriques,
    lire_message_avec_metriques,
)
from src.protocol.mode_b import MessageHandshake, PaquetModeB, SessionModeB
from src.protocol.packet import Paquet
from src.protocol.replay import ProtectionRejeu

DOSSIER_SORTIE = os.path.join("docs", "benchmarks_reseau")


@dataclass
class ResultatReseau:
    mode: str
    taille_rsa: int
    taille_msg: int
    nb_messages: int
    transport: str
    keygen_ms: float
    handshake_duree_ms: float
    handshake_octets: int
    latence_e2e_moy_ms: float
    latence_e2e_med_ms: float
    latence_e2e_p95_ms: float
    crypto_envoi_moy_ms: float
    crypto_rec_moy_ms: float
    octets_reseau_moy_par_msg: float
    debit_msg_s: float
    debit_ko_s: float


def _percentile(valeurs: list[float], p: float) -> float:
    if not valeurs:
        return 0.0
    triees = sorted(valeurs)
    idx = min(len(triees) - 1, max(0, math.ceil(p * len(triees)) - 1))
    return triees[idx]


def entier_positif(valeur: str) -> int:
    """Lit un paramètre entier qui doit être supérieur à zéro."""
    try:
        nombre = int(valeur)
    except ValueError as erreur:
        raise argparse.ArgumentTypeError("Entrez un entier positif.") from erreur
    if nombre <= 0:
        raise argparse.ArgumentTypeError("La valeur doit être supérieure à zéro.")
    return nombre


def _octets_sur_les_deux_liaisons(taille_requete: int, taille_reponse: int) -> int:
    """Compte requête et réponse sur les liaisons Alice–Mallory et Mallory–Bob."""
    return 2 * (taille_requete + taille_reponse)


def _serialiser_trame(obj: dict) -> bytes:
    """Meme format exact que src/network/network_utils.py : JSON UTF-8 + '\\n'."""
    return json.dumps(obj, ensure_ascii=False).encode("utf-8") + b"\n"


def _lire_trame(rfile) -> tuple[dict | None, int]:
    """Lit une trame JSON delimitee par '\\n' (sur connexion persistante ou ponctuelle)."""
    ligne = rfile.readline()
    if not ligne:
        return None, 0
    return json.loads(ligne.decode("utf-8")), len(ligne)


def _dict_vers_paquet_a(d: dict) -> Paquet:
    return Paquet(
        expediteur=d["expediteur"],
        destinataire=d["destinataire"],
        compteur=int(d["compteur"]),
        horodatage=int(d["horodatage"]),
        nonce=base64.b64decode(d["nonce"]),
        cle_session_chiffree=base64.b64decode(d["cle_session_chiffree"]),
        texte_chiffre=base64.b64decode(d["texte_chiffre"]),
        signature=base64.b64decode(d["signature"]),
    )


def _handshake_vers_dict(hs: MessageHandshake, req_id: int) -> dict:
    return {
        "type": "B_HANDSHAKE",
        "req_id": req_id,
        "expediteur": hs.expediteur,
        "destinataire": hs.destinataire,
        "cle_pub_ecdhe": base64.b64encode(hs.cle_pub_ecdhe).decode("ascii"),
        "horodatage": hs.horodatage,
        "signature": base64.b64encode(hs.signature).decode("ascii"),
    }


def _dict_vers_handshake(d: dict) -> MessageHandshake:
    return MessageHandshake(
        expediteur=d["expediteur"],
        destinataire=d["destinataire"],
        cle_pub_ecdhe=base64.b64decode(d["cle_pub_ecdhe"]),
        horodatage=int(d["horodatage"]),
        signature=base64.b64decode(d["signature"]),
    )


def _paquet_b_vers_dict(paquet: PaquetModeB, req_id: int) -> dict:
    return {
        "type": "B_MSG",
        "req_id": req_id,
        "expediteur": paquet.expediteur,
        "destinataire": paquet.destinataire,
        "compteur": paquet.compteur,
        "horodatage": paquet.horodatage,
        "nonce": base64.b64encode(paquet.nonce).decode("ascii"),
        "texte_chiffre": base64.b64encode(paquet.texte_chiffre).decode("ascii"),
    }


def _dict_vers_paquet_b(d: dict) -> PaquetModeB:
    return PaquetModeB(
        expediteur=d["expediteur"],
        destinataire=d["destinataire"],
        compteur=int(d["compteur"]),
        horodatage=int(d["horodatage"]),
        nonce=base64.b64decode(d["nonce"]),
        texte_chiffre=base64.b64decode(d["texte_chiffre"]),
    )


class ServeurBob:
    """Serveur Bob multi-messages (Mode A et Mode B) renvoyant un ACK correle par req_id."""

    def __init__(self, mode: str, cle_priv_bob, cle_pub_alice) -> None:
        self.mode = mode
        self.cle_priv_bob = cle_priv_bob
        self.cle_pub_alice = cle_pub_alice
        self.protection_a = ProtectionRejeu()
        self.session_b = SessionModeB("Bob", "Alice") if mode == "B" else None
        self.stop_event = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port: int = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._boucle, daemon=True)

    def demarrer(self) -> None:
        self.thread.start()

    def arreter(self) -> None:
        self.stop_event.set()
        self.thread.join(timeout=2.0)
        self.sock.close()
        if self.session_b is not None:
            self.session_b.fermer_session()

    def _traiter_trame(self, donnees: dict) -> dict:
        req_id = donnees.get("req_id", 0)
        type_msg = donnees.get("type")

        if type_msg == "A_MSG":
            paquet = _dict_vers_paquet_a(donnees)
            _, metriques = lire_message_avec_metriques(
                paquet,
                "Bob",
                self.cle_priv_bob,
                self.cle_pub_alice,
                self.protection_a,
            )
            crypto_rec_ms = (
                float(metriques["temps_aes_ms"])
                + float(metriques["temps_rsa_oaep_ms"])
                + float(metriques["temps_verification_ms"])
            )
            return {"type": "ACK", "req_id": req_id, "ok": True, "crypto_rec_ms": round(crypto_rec_ms, 4)}

        if type_msg == "B_HANDSHAKE" and self.session_b is not None:
            hs_alice = _dict_vers_handshake(donnees)
            hs_bob, m_init = self.session_b.initier_handshake(self.cle_priv_bob)
            m_fin = self.session_b.finaliser_handshake(hs_alice, self.cle_pub_alice)
            rep = _handshake_vers_dict(hs_bob, req_id)
            rep["crypto_rec_ms"] = round(
                float(m_init["temps_ecdhe_ms"])
                + float(m_init["temps_signature_ms"])
                + float(m_fin["temps_ecdhe_ms"])
                + float(m_fin["temps_verification_ms"]),
                4,
            )
            return rep

        if type_msg == "B_MSG" and self.session_b is not None:
            paquet = _dict_vers_paquet_b(donnees)
            _, metriques = self.session_b.dechiffrer_message(paquet)
            return {
                "type": "ACK",
                "req_id": req_id,
                "ok": True,
                "crypto_rec_ms": round(float(metriques["temps_aes_ms"]), 4),
            }

        return {"type": "ACK", "req_id": req_id, "ok": False, "erreur": "Type inconnu"}

    def _boucle(self) -> None:
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                rfile = conn.makefile("rb")
                while not self.stop_event.is_set():
                    donnees, _ = _lire_trame(rfile)
                    if donnees is None:
                        break
                    reponse = self._traiter_trame(donnees)
                    conn.sendall(_serialiser_trame(reponse))


class RelaisMallory:
    """Relais passif Mallory (scenario nominal 'interception') relayant trames et ACK."""

    def __init__(self, port_bob: int, transport: str) -> None:
        self.port_bob = port_bob
        self.transport = transport
        self.stop_event = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port: int = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._boucle, daemon=True)

    def demarrer(self) -> None:
        self.thread.start()

    def arreter(self) -> None:
        self.stop_event.set()
        self.thread.join(timeout=2.0)
        self.sock.close()

    def _boucle(self) -> None:
        while not self.stop_event.is_set():
            try:
                conn_alice, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            with conn_alice:
                r_alice = conn_alice.makefile("rb")
                if self.transport == "persistante":
                    with socket.create_connection(("127.0.0.1", self.port_bob)) as conn_bob:
                        r_bob = conn_bob.makefile("rb")
                        while not self.stop_event.is_set():
                            ligne = r_alice.readline()
                            if not ligne:
                                break
                            conn_bob.sendall(ligne)
                            rep = r_bob.readline()
                            if not rep:
                                break
                            conn_alice.sendall(rep)
                else:
                    ligne = r_alice.readline()
                    if ligne:
                        with socket.create_connection(("127.0.0.1", self.port_bob)) as conn_bob:
                            conn_bob.sendall(ligne)
                            rep = conn_bob.makefile("rb").readline()
                            if rep:
                                conn_alice.sendall(rep)


def _echanger_trame(
    port_mallory: int,
    trame: bytes,
    sock_persistante: socket.socket | None,
    rfile_persistante,
) -> tuple[dict, int]:
    if sock_persistante is not None and rfile_persistante is not None:
        sock_persistante.sendall(trame)
        rep, taille_rep = _lire_trame(rfile_persistante)
        if rep is None:
            raise ConnectionError("Connexion fermee avant reception de l'ACK.")
        return rep, taille_rep

    with socket.create_connection(("127.0.0.1", port_mallory)) as sock:
        sock.sendall(trame)
        rep, taille_rep = _lire_trame(sock.makefile("rb"))
        if rep is None:
            raise ConnectionError("Connexion fermee avant reception de l'ACK.")
        return rep, taille_rep


def executer_scenario(
    mode: str,
    taille_rsa: int,
    taille_msg: int,
    nb_messages: int,
    transport: str,
) -> ResultatReseau:
    """Execute un scenario reseau complet Alice -> Mallory -> Bob -> ACK."""
    t_kg = time.perf_counter()
    alice_priv, alice_pub = generer_cle_rsa(taille_rsa)
    bob_priv, bob_pub = generer_cle_rsa(taille_rsa)
    keygen_ms = (time.perf_counter() - t_kg) * 1000

    bob = ServeurBob(mode, bob_priv, alice_pub)
    mallory = RelaisMallory(bob.port, transport)
    bob.demarrer()
    mallory.demarrer()

    message = "A" * taille_msg
    latences_e2e_ms: list[float] = []
    crypto_envois_ms: list[float] = []
    crypto_recs_ms: list[float] = []
    octets_reseau_par_message: list[int] = []
    handshake_duree_ms = 0.0
    handshake_octets = 0

    sock_p = None
    rfile_p = None
    session_alice = SessionModeB("Alice", "Bob") if mode == "B" else None

    try:
        if transport == "persistante":
            sock_p = socket.create_connection(("127.0.0.1", mallory.port))
            rfile_p = sock_p.makefile("rb")

        # 1. Handshake Mode B (mesure separement du cout recurrent)
        if mode == "B" and session_alice is not None:
            t_hs0 = time.perf_counter()
            hs_alice, _ = session_alice.initier_handshake(alice_priv)
            trame_hs = _serialiser_trame(_handshake_vers_dict(hs_alice, req_id=0))
            rep_hs, taille_rep_hs = _echanger_trame(mallory.port, trame_hs, sock_p, rfile_p)
            if rep_hs.get("type") != "B_HANDSHAKE" or rep_hs.get("req_id") != 0:
                raise RuntimeError(f"Réponse de handshake invalide : {rep_hs}")
            session_alice.finaliser_handshake(_dict_vers_handshake(rep_hs), bob_pub)
            handshake_duree_ms = (time.perf_counter() - t_hs0) * 1000
            handshake_octets = _octets_sur_les_deux_liaisons(
                len(trame_hs), taille_rep_hs
            )

        # La latence inclut chiffrement, transport, traitement par Bob et ACK.
        t_serie_debut = time.perf_counter()
        for compteur in range(1, nb_messages + 1):
            t_msg0 = time.perf_counter()

            if mode == "A":
                paquet, m_env = creer_message_avec_metriques(
                    "Alice", "Bob", message, compteur, alice_priv, bob_pub
                )
                payload = paquet_vers_dict(paquet)
                payload["type"] = "A_MSG"
                payload["req_id"] = compteur
                trame = _serialiser_trame(payload)
                crypto_env = (
                    float(m_env["temps_aes_ms"])
                    + float(m_env["temps_rsa_oaep_ms"])
                    + float(m_env["temps_signature_ms"])
                )
            else:
                assert session_alice is not None
                paquet_b, m_env = session_alice.chiffrer_message(message)
                trame = _serialiser_trame(_paquet_b_vers_dict(paquet_b, req_id=compteur))
                crypto_env = float(m_env["temps_aes_ms"])

            rep, taille_rep = _echanger_trame(mallory.port, trame, sock_p, rfile_p)
            latence_e2e_ms = (time.perf_counter() - t_msg0) * 1000

            if (
                rep.get("type") != "ACK"
                or not rep.get("ok")
                or rep.get("req_id") != compteur
            ):
                raise RuntimeError(f"ACK invalide recu pour req_id={compteur} : {rep}")

            latences_e2e_ms.append(latence_e2e_ms)
            crypto_envois_ms.append(crypto_env)
            crypto_recs_ms.append(float(rep.get("crypto_rec_ms", 0.0)))
            octets_reseau_par_message.append(
                _octets_sur_les_deux_liaisons(len(trame), taille_rep)
            )

        duree_serie_s = max(time.perf_counter() - t_serie_debut, 1e-9)
    finally:
        if sock_p is not None:
            sock_p.close()
        if session_alice is not None:
            session_alice.fermer_session()
        mallory.arreter()
        bob.arreter()

    return ResultatReseau(
        mode=mode,
        taille_rsa=taille_rsa,
        taille_msg=taille_msg,
        nb_messages=nb_messages,
        transport=transport,
        keygen_ms=round(keygen_ms, 2),
        handshake_duree_ms=round(handshake_duree_ms, 3),
        handshake_octets=handshake_octets,
        latence_e2e_moy_ms=round(statistics.mean(latences_e2e_ms), 3),
        latence_e2e_med_ms=round(statistics.median(latences_e2e_ms), 3),
        latence_e2e_p95_ms=round(_percentile(latences_e2e_ms, 0.95), 3),
        crypto_envoi_moy_ms=round(statistics.mean(crypto_envois_ms), 3),
        crypto_rec_moy_ms=round(statistics.mean(crypto_recs_ms), 3),
        octets_reseau_moy_par_msg=round(
            statistics.mean(octets_reseau_par_message), 1
        ),
        debit_msg_s=round(nb_messages / duree_serie_s, 1),
        debit_ko_s=round(
            (sum(octets_reseau_par_message) / 1024.0) / duree_serie_s, 1
        ),
    )


def afficher_tableau(resultats: list[ResultatReseau]) -> None:
    print(
        f"\n{'Mode':<4} | {'RSA':>4} | {'Msg(o)':>6} | {'Transport':<11} | "
        f"{'HS(ms)':>7} | {'HS(o)':>6} | {'E2E moy':>8} | {'med':>7} | {'p95':>7} | "
        f"{'Réseau(o/msg)':>13} | {'msg/s':>7} | {'Ko/s':>7}"
    )
    print("-" * 116)
    for r in resultats:
        print(
            f"{r.mode:<4} | {r.taille_rsa:>4} | {r.taille_msg:>6} | {r.transport:<11} | "
            f"{r.handshake_duree_ms:>7.2f} | {r.handshake_octets:>6} | "
            f"{r.latence_e2e_moy_ms:>8.2f} | {r.latence_e2e_med_ms:>7.2f} | "
            f"{r.latence_e2e_p95_ms:>7.2f} | {r.octets_reseau_moy_par_msg:>13.0f} | "
            f"{r.debit_msg_s:>7.1f} | {r.debit_ko_s:>7.1f}"
        )


def generer_graphiques(resultats: list[ResultatReseau], dossier: str = DOSSIER_SORTIE) -> None:
    os.makedirs(dossier, exist_ok=True)
    taille_ref = min(r.taille_msg for r in resultats)
    transport_ref = "persistante" if any(r.transport == "persistante" for r in resultats) else resultats[0].transport

    ref_rows = [r for r in resultats if r.taille_msg == taille_ref and r.transport == transport_ref]
    labels = [f"Mode {r.mode}\nRSA-{r.taille_rsa}" for r in ref_rows]

    # 1. Latence applicative, de la préparation du message à la réception de l'ACK.
    if ref_rows:
        fig, ax = plt.subplots(figsize=(9, 4.8))
        x = list(range(len(ref_rows)))
        w = 0.25
        ax.bar(
            [i - w for i in x],
            [r.latence_e2e_moy_ms for r in ref_rows],
            width=w,
            label="Moyenne",
            color="#4C78A8",
        )
        ax.bar(
            x,
            [r.latence_e2e_med_ms for r in ref_rows],
            width=w,
            label="Médiane",
            color="#54A24B",
        )
        ax.bar(
            [i + w for i in x],
            [r.latence_e2e_p95_ms for r in ref_rows],
            width=w,
            label="p95",
            color="#E45756",
        )
        ax.set_xticks(x)
        ax.set_xticklabels(labels)
        ax.set_ylabel("Latence applicative (ms)")
        ax.set_title(
            f"Latence de la préparation à l'ACK ({taille_ref} o, {transport_ref})"
        )
        ax.legend()
        ax.grid(axis="y", linestyle="--", alpha=0.4)
        fig.tight_layout()
        fig.savefig(os.path.join(dossier, "01_latence_e2e.png"), dpi=150)
        plt.close(fig)

    # 2. Trames applicatives relayées sur les deux liaisons, ACK compris.
    if ref_rows:
        fig, ax = plt.subplots(figsize=(9, 4.8))
        couleurs = ["#4C78A8" if r.mode == "A" else "#54A24B" for r in ref_rows]
        barres = ax.bar(
            labels,
            [r.octets_reseau_moy_par_msg for r in ref_rows],
            color=couleurs,
        )
        ax.set_ylabel("Octets applicatifs par message (deux liaisons)")
        ax.set_title(
            f"Trames relayées et ACK, hors en-têtes TCP/IP ({taille_ref} o)"
        )
        ax.grid(axis="y", linestyle="--", alpha=0.4)
        for barre, r in zip(barres, ref_rows):
            note = f"{int(r.octets_reseau_moy_par_msg)} o"
            if r.mode == "B":
                note += f"\n(HS: {r.handshake_octets} o)"
            ax.text(barre.get_x() + barre.get_width() / 2, barre.get_height(), note, ha="center", va="bottom", fontsize=8)
        fig.tight_layout()
        fig.savefig(os.path.join(dossier, "02_taille_fil_comparable.png"), dpi=150)
        plt.close(fig)

    # 3. Handshake Mode B vs cout recurrent par message
    rows_b = [r for r in ref_rows if r.mode == "B"]
    if rows_b:
        fig, ax = plt.subplots(figsize=(8, 4.5))
        lbl_b = [f"RSA-{r.taille_rsa}" for r in rows_b]
        x = list(range(len(rows_b)))
        w = 0.32
        ax.bar(
            [i - w / 2 for i in x],
            [r.handshake_duree_ms for r in rows_b],
            width=w,
            label="Handshake initial (une fois)",
            color="#F58518",
        )
        ax.bar(
            [i + w / 2 for i in x],
            [r.latence_e2e_moy_ms for r in rows_b],
            width=w,
            label="Message récurrent (latence moyenne)",
            color="#54A24B",
        )
        ax.set_xticks(x)
        ax.set_xticklabels(lbl_b)
        ax.set_ylabel("Durée applicative (ms)")
        ax.set_title(
            f"Mode B : handshake et message récurrent ({transport_ref}; une unité chacun)"
        )
        ax.legend()
        ax.grid(axis="y", linestyle="--", alpha=0.4)
        fig.tight_layout()
        fig.savefig(os.path.join(dossier, "03_handshake_vs_recurrent.png"), dpi=150)
        plt.close(fig)

    # 4. Impact de la taille du message sur la latence (RSA de référence).
    tailles_distinctes = sorted({r.taille_msg for r in resultats})
    if len(tailles_distinctes) > 1:
        rsa_ref = min(r.taille_rsa for r in resultats)
        fig, ax = plt.subplots(figsize=(8.5, 4.6))
        for mode, couleur in (("A", "#4C78A8"), ("B", "#54A24B")):
            pts = sorted(
                [r for r in resultats if r.mode == mode and r.taille_rsa == rsa_ref and r.transport == transport_ref],
                key=lambda r: r.taille_msg,
            )
            if pts:
                ax.plot(
                    [p.taille_msg for p in pts],
                    [p.latence_e2e_moy_ms for p in pts],
                    marker="o",
                    label=f"Mode {mode} (RSA-{rsa_ref})",
                    color=couleur,
                )
        ax.set_xscale("log", base=2)
        ax.set_xlabel("Taille du message (octets, échelle log2)")
        ax.set_ylabel("Latence applicative moyenne (ms)")
        ax.set_title(f"Impact de la taille du message sur la latence ({transport_ref})")
        ax.legend()
        ax.grid(True, linestyle="--", alpha=0.4)
        fig.tight_layout()
        fig.savefig(os.path.join(dossier, "04_impact_taille_message.png"), dpi=150)
        plt.close(fig)


def enregistrer_csv(resultats: list[ResultatReseau], dossier: str = DOSSIER_SORTIE) -> str:
    """Conserve les mesures brutes affichées dans le tableau."""
    os.makedirs(dossier, exist_ok=True)
    chemin = os.path.join(dossier, "resultats_reseau.csv")
    with open(chemin, "w", newline="", encoding="utf-8") as fichier:
        colonnes = list(asdict(resultats[0]).keys())
        writer = csv.DictWriter(fichier, fieldnames=colonnes)
        writer.writeheader()
        writer.writerows(asdict(resultat) for resultat in resultats)
    return chemin


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark reseau Alice -> Mallory -> Bob -> ACK")
    parser.add_argument("--modes", nargs="+", choices=["A", "B"], default=["A", "B"])
    parser.add_argument("--rsa", nargs="+", type=int, choices=[2048, 3072, 4096], default=[2048, 3072, 4096])
    parser.add_argument("--tailles-msg", nargs="+", type=entier_positif, default=[64, 1024, 16384])
    parser.add_argument("--nb-messages", type=entier_positif, default=100)
    parser.add_argument("--transport", choices=["persistante", "par_message", "les_deux"], default="les_deux")
    parser.add_argument(
        "--matrice-complete",
        action="store_true",
        help="Teste toutes les combinaisons mode, RSA et taille de message.",
    )
    args = parser.parse_args()

    transports = ["persistante", "par_message"] if args.transport == "les_deux" else [args.transport]
    resultats: list[ResultatReseau] = []
    taille_reference = min(args.tailles_msg)
    rsa_reference = min(args.rsa)

    if not args.matrice_complete:
        print(
            f"Matrice réduite : toutes les clés RSA pour {taille_reference} o, "
            f"puis toutes les tailles de message avec RSA-{rsa_reference}."
        )

    for transport in transports:
        for taille_msg in args.tailles_msg:
            for mode in args.modes:
                for taille_rsa in args.rsa:
                    if (
                        not args.matrice_complete
                        and taille_msg != taille_reference
                        and taille_rsa != rsa_reference
                    ):
                        continue
                    res = executer_scenario(mode, taille_rsa, taille_msg, args.nb_messages, transport)
                    resultats.append(res)

    afficher_tableau(resultats)
    chemin_csv = enregistrer_csv(resultats)
    generer_graphiques(resultats)
    print(f"\nMesures CSV enregistrées dans : {chemin_csv}")
    print(f"\nGraphiques reseau enregistres dans : {DOSSIER_SORTIE}/")


if __name__ == "__main__":
    main()