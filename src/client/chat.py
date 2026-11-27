"""Messagerie hybride - client local interactif (Mode A / Mode B + tableau de bord)."""

from __future__ import annotations

import base64
import json

from src.crypto_core.rsa import generer_cle_rsa
from src.performance.tableau_bord import SuiviSessionPerf
from src.protocol.mode_a import (
    creer_message_avec_metriques,
    lire_message_avec_metriques,
)
from src.protocol.mode_b import MessageHandshake, PaquetModeB, SessionModeB
from src.protocol.replay import ProtectionRejeu


def _choisir_mode() -> str:
    choix = input("Mode d'etablissement de cle [A = RSA-OAEP / B = ECDHE Forward Secrecy] (defaut B): ").strip().upper()
    return "A" if choix == "A" else "B"


def _choisir_taille_rsa() -> int:
    choix = input("Taille des cles RSA [2048 / 4096] (defaut 2048): ").strip()
    return 4096 if choix == "4096" else 2048


def _executer_mode_a(
    expediteur: str,
    destinataire: str,
    taille_rsa: int,
    cle_priv_exp,
    cle_pub_exp,
    cle_priv_dest,
    cle_pub_dest,
) -> None:
    suivi = SuiviSessionPerf(mode="A", taille_rsa=taille_rsa)
    protection = ProtectionRejeu()
    compteur = 0
    dernier_paquet = None

    print("\n--- Session Mode A demarree (tapez 'fin' pour quitter) ---")
    while True:
        texte = input(f"\n[{expediteur} -> {destinataire}] Message : ").strip()
        if not texte or texte.lower() == "fin":
            break

        compteur += 1
        paquet, metriques_envoi = creer_message_avec_metriques(
            expediteur,
            destinataire,
            texte,
            compteur=compteur,
            cle_privee_expediteur=cle_priv_exp,
            cle_publique_destinataire=cle_pub_dest,
        )
        dernier_paquet = paquet

        paquet_affiche = {
            "cle_session_chiffree": base64.b64encode(paquet.cle_session_chiffree).decode("ascii"),
            "compteur": paquet.compteur,
            "destinataire": paquet.destinataire,
            "expediteur": paquet.expediteur,
            "horodatage": paquet.horodatage,
            "nonce": base64.b64encode(paquet.nonce).decode("ascii"),
            "signature": base64.b64encode(paquet.signature).decode("ascii"),
            "texte_chiffre": base64.b64encode(paquet.texte_chiffre).decode("ascii"),
        }
        print("\nPaquet transmis (chiffre) :")
        print(json.dumps(paquet_affiche, indent=2, sort_keys=True))

        texte_recu, metriques_rec = lire_message_avec_metriques(
            paquet,
            destinataire,
            cle_priv_dest,
            cle_pub_exp,
            protection,
        )
        print(f"\n{destinataire} a recu : {texte_recu}")

        metriques_message = {
            "etape": f"message #{compteur}",
            "temps_aes_ms": round(
                float(metriques_envoi["temps_aes_ms"]) + float(metriques_rec["temps_aes_ms"]), 4
            ),
            "temps_rsa_oaep_ms": round(
                float(metriques_envoi["temps_rsa_oaep_ms"]) + float(metriques_rec["temps_rsa_oaep_ms"]), 4
            ),
            "temps_signature_ms": metriques_envoi["temps_signature_ms"],
            "temps_verification_ms": metriques_rec["temps_verification_ms"],
            "taille_paquet_octets": metriques_envoi["taille_paquet_octets"],
        }
        suivi.enregistrer(metriques_message, afficher=True)

    if dernier_paquet is not None:
        try:
            lire_message_avec_metriques(
                dernier_paquet,
                destinataire,
                cle_priv_dest,
                cle_pub_exp,
                protection,
            )
        except ValueError as erreur:
            print(f"\n[Anti-rejeu] Rejeu du dernier paquet refuse : {erreur}")

    suivi.afficher_resume()


def _executer_mode_b(
    expediteur: str,
    destinataire: str,
    taille_rsa: int,
    cle_priv_exp,
    cle_pub_exp,
    cle_priv_dest,
    cle_pub_dest,
) -> None:
    suivi = SuiviSessionPerf(mode="B", taille_rsa=taille_rsa)
    session_exp = SessionModeB(expediteur, destinataire)
    session_dest = SessionModeB(destinataire, expediteur)

    print("\n--- Handshake ECDHE X25519 authentifie par RSA-PSS ---")
    hs_exp, m_exp_init = session_exp.initier_handshake(cle_priv_exp)
    hs_dest, m_dest_init = session_dest.initier_handshake(cle_priv_dest)

    m_dest_fin = session_dest.finaliser_handshake(
        MessageHandshake.depuis_octets(hs_exp.vers_octets()),
        cle_pub_exp,
    )
    m_exp_fin = session_exp.finaliser_handshake(
        MessageHandshake.depuis_octets(hs_dest.vers_octets()),
        cle_pub_dest,
    )

    metriques_hs = {
        "etape": "handshake_mutuel",
        "temps_aes_ms": 0.0,
        "temps_ecdhe_ms": round(
            float(m_exp_init["temps_ecdhe_ms"])
            + float(m_dest_init["temps_ecdhe_ms"])
            + float(m_exp_fin["temps_ecdhe_ms"])
            + float(m_dest_fin["temps_ecdhe_ms"]),
            4,
        ),
        "temps_signature_ms": round(
            float(m_exp_init["temps_signature_ms"]) + float(m_dest_init["temps_signature_ms"]),
            4,
        ),
        "temps_verification_ms": round(
            float(m_exp_fin["temps_verification_ms"]) + float(m_dest_fin["temps_verification_ms"]),
            4,
        ),
        "taille_paquet_octets": int(m_exp_init["taille_paquet_octets"]) + int(m_dest_init["taille_paquet_octets"]),
    }
    print("Cle de session AES-256 derivee (cles privees ephemeres deja detruites).")
    suivi.enregistrer(metriques_hs, afficher=True)

    dernier_paquet = None
    compteur = 0

    print("\n--- Session Mode B demarree (tapez 'fin' pour quitter) ---")
    while True:
        texte = input(f"\n[{expediteur} -> {destinataire}] Message : ").strip()
        if not texte or texte.lower() == "fin":
            break

        compteur += 1
        paquet, metriques_envoi = session_exp.chiffrer_message(texte)
        paquet_octets = paquet.vers_octets()
        dernier_paquet = PaquetModeB.depuis_octets(paquet_octets)

        print("\nPaquet transmis (chiffre) :")
        print(json.dumps(json.loads(paquet_octets.decode("utf-8")), indent=2, sort_keys=True))

        texte_recu, metriques_rec = session_dest.dechiffrer_message(dernier_paquet)
        print(f"\n{destinataire} a recu : {texte_recu}")

        metriques_message = {
            "etape": f"message #{compteur}",
            "temps_aes_ms": round(
                float(metriques_envoi["temps_aes_ms"]) + float(metriques_rec["temps_aes_ms"]), 4
            ),
            "temps_signature_ms": 0.0,
            "temps_verification_ms": 0.0,
            "taille_paquet_octets": metriques_envoi["taille_paquet_octets"],
        }
        suivi.enregistrer(metriques_message, afficher=True)

    if dernier_paquet is not None:
        try:
            session_dest.dechiffrer_message(dernier_paquet)
        except ValueError as erreur:
            print(f"\n[Anti-rejeu] Rejeu du dernier paquet refuse : {erreur}")

    # Destruction explicite de la cle de session en fin de conversation (Forward Secrecy)
    session_exp.fermer_session()
    session_dest.fermer_session()
    print("\n[Forward Secrecy] Fin de conversation : cle de session effacee de la memoire.")
    suivi.afficher_resume()


def main() -> None:
    """Lance une demonstration locale en Mode A ou Mode B avec mesures en direct."""
    print("Messagerie hybride - demonstration locale")

    expediteur = input("Nom de l'expediteur (defaut Alice): ").strip() or "Alice"
    destinataire = input("Nom du destinataire (defaut Bob): ").strip() or "Bob"
    mode = _choisir_mode()
    taille_rsa = _choisir_taille_rsa()

    print(f"\nGeneration des identites RSA-{taille_rsa}...")
    cle_priv_exp, cle_pub_exp = generer_cle_rsa(taille_rsa)
    cle_priv_dest, cle_pub_dest = generer_cle_rsa(taille_rsa)

    if mode == "A":
        _executer_mode_a(
            expediteur, destinataire, taille_rsa,
            cle_priv_exp, cle_pub_exp, cle_priv_dest, cle_pub_dest,
        )
    else:
        _executer_mode_b(
            expediteur, destinataire, taille_rsa,
            cle_priv_exp, cle_pub_exp, cle_priv_dest, cle_pub_dest,
        )


if __name__ == "__main__":
    main()