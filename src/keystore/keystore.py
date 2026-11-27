"""Coffre-fort local pour les clés privées RSA."""

from pathlib import Path
import base64
import getpass
import json
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from src.config.config_securite import MIN_CHAR_MDP, TAILLE_NONCE, TAILLE_SEL, obtenir_profil
from src.crypto_core.aes import chiffrer_avec_nonce, dechiffrer, deriver_cle
from src.crypto_core.rsa import charger_cle_privee,export_pem,export_pem_public,generer_cle_rsa,verifier_correspondance_cles


DOSSIER_CLES = Path(__file__).resolve().parent / "cles"


def _valider_utilisateur(user: str) -> None:
    if not user or user in {".", ".."} or Path(user).name != user:
        raise ValueError("Le nom d'utilisateur ne doit pas contenir de caractères spéciaux.")


class KeyStore:
    """Crée ou ouvre le coffre-fort d'un utilisateur."""

    def __init__(self, user: str) -> None:
        _valider_utilisateur(user)
        self.user = user
        self.dossier_cles = DOSSIER_CLES
        self.cle_privee: RSAPrivateKey | None = None
        self.cle_publique: RSAPublicKey | None = None

    def existe(self) -> bool:
        chemin_prive = self.dossier_cles / f"{self.user}.key.enc"
        chemin_public = self.dossier_cles / f"{self.user}.pub.pem"

        if chemin_prive.exists() and not chemin_public.exists():
            raise RuntimeError("Le stockage des clés est incomplet.")
        if not chemin_prive.exists() and chemin_public.exists():
            ancien_prive = self.dossier_cles / f"{self.user}.key.pem"
            if ancien_prive.is_file():
                return False
            raise RuntimeError("Le stockage des clés est incomplet.")

        return chemin_prive.is_file() and chemin_public.is_file()

    @staticmethod
    def creer_mot_de_passe():
        while True:
            mdp1 = getpass.getpass("Entrez un mot de passe : ")
            mdp2 = getpass.getpass("Confirmez le mot de passe : ")
            if len(mdp1) < MIN_CHAR_MDP:
                print(f"{MIN_CHAR_MDP} caractères minimum")
            elif mdp1 != mdp2:
                print("Les deux mots de passe ne correspondent pas")
            else:
                return mdp1

    def creer(self,cle_privee: RSAPrivateKey | None = None,cle_publique: RSAPublicKey | None = None):
        """Crée un coffre neuf, ou chiffre une paire existante lors d'une migration."""
        if self.existe():
            raise FileExistsError("L'utilisateur existe déjà")
        niveau = int(input("Choisissez un niveau de sécurité ""(0 - Léger, 1 - Standard, 2 - Renforcé, 3 - Maximum) : "))
        profil = obtenir_profil(niveau)

        if cle_privee is None and cle_publique is None:
            cle_privee, cle_publique = generer_cle_rsa(profil["rsa_bits"])
        elif cle_privee is None or cle_publique is None:
            raise ValueError("Il faut fournir les deux clés RSA, ou aucune.")

        assert cle_privee is not None and cle_publique is not None

        if not verifier_correspondance_cles(cle_privee, cle_publique):
            raise ValueError("La clé publique ne correspond pas à la clé privée.")

        mot_de_passe = self.creer_mot_de_passe()
        cle_priv_pem = export_pem(cle_privee)
        sel = secrets.token_bytes(TAILLE_SEL)
        nonce = secrets.token_bytes(TAILLE_NONCE)

        parametres_scrypt = {"n": profil["scrypt_n"],"r": profil["scrypt_r"],"p": profil["scrypt_p"]}

        entete = {
            "scrypt": parametres_scrypt,
            "sel": base64.b64encode(sel).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
        }
        aad = json.dumps(
            {"entete": entete, "pseudo": self.user},
            sort_keys=True,
            separators=(",", ":")).encode("utf-8")

        cle_aes = deriver_cle(
            mot_de_passe,
            sel,
            parametres_scrypt["n"],
            parametres_scrypt["r"],
            parametres_scrypt["p"],
        )
        _, texte_chiffre = chiffrer_avec_nonce(cle_aes, cle_priv_pem, nonce, aad)

        self.dossier_cles.mkdir(parents=True, exist_ok=True)
        self.cle_privee = cle_privee
        self.cle_publique = cle_publique
        self.enregistrer_dans_fic(entete, texte_chiffre, cle_publique)

    def ouvrir(self, mot_de_passe: str | None = None) -> RSAPrivateKey:
        """Déverrouille la clé privée et charge la clé publique de l'utilisateur."""
        if not self.existe():
            raise FileNotFoundError(f"Aucun coffre-fort trouvé pour {self.user}.")

        chemin = self.dossier_cles / f"{self.user}.key.enc"
        donnees = json.loads(chemin.read_text(encoding="utf-8"))
        if donnees.get("pseudo") != self.user:
            raise ValueError("L'utilisateur du fichier ne correspond pas.")

        entete = donnees["entete"]
        parametres = entete["scrypt"]
        if mot_de_passe is None:
            mot_de_passe = getpass.getpass(f"Mot de passe de {self.user} : ")

        sel = base64.b64decode(entete["sel"])
        nonce = base64.b64decode(entete["nonce"])
        cle_aes = deriver_cle(
            mot_de_passe,
            sel,
            parametres["n"],
            parametres["r"],
            parametres["p"],
        )
        aad = json.dumps(
            {"entete": entete, "pseudo": self.user},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        texte_chiffre = base64.b64decode(donnees["texte_chiffre"])

        try:
            cle_priv_pem = dechiffrer(cle_aes, nonce, texte_chiffre, aad)
        except InvalidTag:
            raise ValueError("Mot de passe incorrect.") from None

        cle_privee = charger_cle_privee(cle_priv_pem)
        cle_publique = charger_cle_publique(self.user)
        if not verifier_correspondance_cles(cle_privee, cle_publique):
            raise ValueError("La clé publique ne correspond pas à la clé privée.")

        self.cle_privee = cle_privee
        self.cle_publique = cle_publique
        return cle_privee

    def enregistrer_dans_fic(self, entete: dict, texte_chiffre: bytes, cle_publique: RSAPublicKey):
        donnees = {
            "entete": entete,
            "pseudo": self.user,
            "texte_chiffre": base64.b64encode(texte_chiffre).decode("ascii"),
        }
        chemin_prive = self.dossier_cles / f"{self.user}.key.enc"
        chemin_prive.write_text(json.dumps(donnees, indent=4),encoding="utf-8")

        chemin_public = self.dossier_cles / f"{self.user}.pub.pem"
        chemin_public.write_bytes(export_pem_public(cle_publique))


def charger_cle_publique(user: str) -> RSAPublicKey:
    """Charge une clé publique locale sans demander le mot de passe du coffre."""
    coffre = KeyStore(user)
    chemin = coffre.dossier_cles / f"{user}.pub.pem"
    if not chemin.is_file():
        raise FileNotFoundError(
            f"Aucune clé publique trouvée pour {user}. "
            f"Créez son identité avec 'python -m src.keystore.main {user}'."
        )
    cle_publique = serialization.load_pem_public_key(chemin.read_bytes())
    if not isinstance(cle_publique, RSAPublicKey):
        raise ValueError(f"La clé publique de {user} n'est pas une clé RSA.")
    return cle_publique


def ouvrir_coffre(user: str) -> RSAPrivateKey:
    """Déverrouille un coffre existant; la création reste une étape explicite."""
    coffre = KeyStore(user)
    if not coffre.existe():
        raise FileNotFoundError(
            f"Aucun coffre pour {user}. Créez-le avec "
            f"'python -m src.keystore.main {user}'."
        )
    return coffre.ouvrir()
