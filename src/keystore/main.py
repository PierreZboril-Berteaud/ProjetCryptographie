"""Crée ou déverrouille le coffre-fort d'un utilisateur."""

import argparse

from cryptography.hazmat.primitives import serialization

from src.keystore.keystore import KeyStore


def _supprimer_ancienne_cle_en_clair(coffre: KeyStore):
    ancien_prive = coffre.dossier_cles / f"{coffre.user}.key.pem"
    if not ancien_prive.exists():
        return
    ancien_prive.unlink()
    print(f"Ancienne clé privée en clair de {coffre.user} supprimée.")


def _migrer_cle_en_clair(coffre: KeyStore):
    """Chiffre une ancienne clé PEM avant de supprimer son fichier en clair."""
    ancien_prive = coffre.dossier_cles / f"{coffre.user}.key.pem"
    ancienne_publique = coffre.dossier_cles / f"{coffre.user}.pub.pem"

    if ancien_prive.exists() != ancienne_publique.exists():
        raise RuntimeError(
            f"Anciennes clés incomplètes pour {coffre.user}; "
            "vérifiez les fichiers PEM avant de continuer."
        )
    if not ancien_prive.is_file():
        return False

    cle_privee = serialization.load_pem_private_key(
        ancien_prive.read_bytes(),
        password=None,
    )
    cle_publique = serialization.load_pem_public_key(ancienne_publique.read_bytes())
    coffre.creer(cle_privee, cle_publique)
    ancien_prive.unlink()
    print(f"Ancienne clé privée de {coffre.user} migrée et supprimée du disque.")
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description="Coffre-fort de clés RSA")
    parser.add_argument(
        "utilisateur",
        nargs="?",
        help="Alice ou Bob (si omis, le nom sera demandé)",
    )
    arguments = parser.parse_args()

    utilisateur = arguments.utilisateur or input("Nom de l'utilisateur : ").strip()
    if not utilisateur:
        raise ValueError("Le nom de l'utilisateur ne peut pas être vide.")

    coffre = KeyStore(utilisateur)
    if coffre.existe():
        coffre.ouvrir()
        _supprimer_ancienne_cle_en_clair(coffre)
        print(f"Coffre de {utilisateur} déverrouillé.")
    elif not _migrer_cle_en_clair(coffre):
        coffre.creer()
        print(f"Coffre de {utilisateur} créé.")


if __name__ == "__main__":
    main()
