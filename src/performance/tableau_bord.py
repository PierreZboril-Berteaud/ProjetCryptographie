"""Tableau de bord en direct des performances cryptographiques côté client."""

from __future__ import annotations


def afficher_metriques_message(
    metriques: dict[str, float | int],
    mode: str = "A",
    taille_rsa: int | None = None,
) -> None:
    """Affiche en direct les temps (ms) et la taille du paquet pour un message."""
    etape = str(metriques.get("etape", "message"))
    aes_ms = float(metriques.get("temps_aes_ms", 0.0))
    sig_ms = float(metriques.get("temps_signature_ms", 0.0))
    verif_ms = float(metriques.get("temps_verification_ms", 0.0))
    taille_octets = int(metriques.get("taille_paquet_octets", 0))

    label_rsa = f" | RSA-{taille_rsa}" if taille_rsa else ""
    entete = f"[Perf | Mode {mode}{label_rsa} | {etape}]"

    lignes = [
        f"  AES-GCM       : {aes_ms:.3f} ms",
        f"  Signature     : {sig_ms:.3f} ms",
        f"  Verification  : {verif_ms:.3f} ms",
    ]
    if "temps_rsa_oaep_ms" in metriques:
        lignes.append(f"  RSA-OAEP      : {float(metriques['temps_rsa_oaep_ms']):.3f} ms")
    if "temps_ecdhe_ms" in metriques:
        lignes.append(f"  ECDHE/HKDF    : {float(metriques['temps_ecdhe_ms']):.3f} ms")
    lignes.append(f"  Taille paquet : {taille_octets} octets")

    print(entete)
    for ligne in lignes:
        print(ligne)


class SuiviSessionPerf:
    """Accumule les métriques d'une conversation pour afficher un bilan final."""

    def __init__(self, mode: str, taille_rsa: int = 2048) -> None:
        self.mode = mode
        self.taille_rsa = taille_rsa
        self.historique: list[dict[str, float | int]] = []

    def enregistrer(self, metriques: dict[str, float | int], afficher: bool = True) -> None:
        self.historique.append(metriques)
        if afficher:
            afficher_metriques_message(metriques, mode=self.mode, taille_rsa=self.taille_rsa)

    def afficher_resume(self) -> None:
        if not self.historique:
            return
        nb = len(self.historique)
        moy_aes = sum(float(m.get("temps_aes_ms", 0.0)) for m in self.historique) / nb
        moy_sig = sum(float(m.get("temps_signature_ms", 0.0)) for m in self.historique) / nb
        moy_verif = sum(float(m.get("temps_verification_ms", 0.0)) for m in self.historique) / nb
        moy_taille = sum(int(m.get("taille_paquet_octets", 0)) for m in self.historique) / nb

        print(f"\n=== Bilan session (Mode {self.mode} | RSA-{self.taille_rsa} | {nb} opérations) ===")
        print(f"  Moy. AES-GCM       : {moy_aes:.3f} ms")
        print(f"  Moy. Signature     : {moy_sig:.3f} ms")
        print(f"  Moy. Verification  : {moy_verif:.3f} ms")
        print(f"  Moy. Taille paquet : {moy_taille:.1f} octets")