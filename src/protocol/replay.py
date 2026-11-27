"""Protection simple contre le rejeu dans un processus en cours."""


class ProtectionRejeu:
    """Garde en memoire le dernier compteur accepte pour chaque conversation."""

    def __init__(self) -> None:
        self._derniers_compteurs: dict[tuple[str, str], int] = {}

    def verifier(self, expediteur: str, destinataire: str, compteur: int) -> None:
        """Refuse un compteur deja vu ou plus ancien."""
        cle_conversation = (expediteur, destinataire)
        dernier = self._derniers_compteurs.get(cle_conversation, 0)
        if compteur <= dernier:
            raise ValueError(
                f"Rejeu refuse: compteur {compteur}, dernier compteur accepte {dernier}."
            )

    def enregistrer(self, expediteur: str, destinataire: str, compteur: int) -> None:
        """Enregistre le compteur apres validation complete du message."""
        self._derniers_compteurs[(expediteur, destinataire)] = compteur
