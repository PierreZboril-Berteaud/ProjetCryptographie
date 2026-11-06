from pathlib import Path
from src.crypto_core.rsa import export_pem, export_pem_public, charger_cle_privee, verifier_correspondance_cles
from src.crypto_core.aes import chiffrer_avec_nonce, deriver_cle, dechiffrer
import json, base64, getpass, secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from src.config.config_securite import obtenir_profil, TAILLE_SEL, TAILLE_NONCE, MIN_CHAR_MDP


class KeyStore:

    def __init__(self, user, cle_priv, cle_pub):
        if not user or user in {".", ".."} or Path(user).name != user:
            raise ValueError("Le nom d'utilisateur ne doit pas contenir de caractères spéciaux.")

        self.user = user
        self.dossier_cles = Path(__file__).resolve().parent / "cles"

        self.cle_privee = cle_priv
        self.cle_publique = cle_pub

        if self.existe():
            self.ouvrir()
        else:
            self.creer()

    def existe(self):
        chemin_prive = self.dossier_cles / f"{self.user}.key.enc"
        chemin_public = self.dossier_cles / f"{self.user}.pub.pem"

        if chemin_prive.exists() != chemin_public.exists():
            raise RuntimeError("Le stockage des clés est incomplet.")

        return chemin_prive.is_file() and chemin_public.is_file()

    def creer_mot_de_passe(self):
        while True:
            mdp1 = getpass.getpass("Entrez un mot de passe : ")
            mdp2 = getpass.getpass("Confirmez le mot de passe : ")
            if len(mdp1) < MIN_CHAR_MDP:
                print(f"{MIN_CHAR_MDP} caractères minimum")
            elif mdp1 != mdp2:
                print("Les deux mots de passe ne correspondent pas")
            else:
                return mdp1
        
    def creer(self):
        if self.existe():
            raise FileExistsError("L'utilisateur existe déjà")
        niveau = int(input("Choisissez un niveau de sécurité (0 - Leger, 1 - Standard, 2 - Renforcé, 3 - Maximum) : "))
        profil = obtenir_profil(niveau)

        n = profil["scrypt_n"]
        r = profil["scrypt_r"]
        p = profil["scrypt_p"]

        mdp = self.creer_mot_de_passe()

        #formate la clé privée pour pouvoir l'enregistrer en fichier
        cle_priv_pem = export_pem(self.cle_privee)

        #Ajoute des bits aléatoires au mdp, permet plus de securite
        sel = secrets.token_bytes(TAILLE_SEL)
        nonce = secrets.token_bytes(TAILLE_NONCE)

        #Transforme un mot de passe en clé crypto
        cle_aes = deriver_cle(mdp, sel, n, r, p)

        entete = {
            "scrypt": {"n": n, "r": r, "p": p},
            "sel": base64.b64encode(sel).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
        }

        aad = json.dumps({"entete": entete, "pseudo": self.user},sort_keys=True,separators=(",", ":"),).encode("utf-8")

        nonce, texte_chiffre = chiffrer_avec_nonce(cle_aes, cle_priv_pem, nonce, aad)

        self.enregistrer_dans_fic(entete, texte_chiffre)

    def ouvrir(self, mot_de_passe=None):
        chemin = self.dossier_cles / f"{self.user}.key.enc"
        if not chemin.is_file():
            raise FileNotFoundError("Aucune clé privée chiffrée trouvée.")

        with open(chemin, "r", encoding="utf-8") as fichier:
            donnees = json.load(fichier)

        # Vérifier que le fichier correspond bien au pseudo demandé
        if donnees.get("pseudo") != self.user:
            raise ValueError("L'utilisateur du fichier ne correspond pas.")

        entete = donnees["entete"]
        parametres = entete["scrypt"]

        # 2. Demander le mot de passe
        if mot_de_passe is None:
            mot_de_passe = getpass.getpass("Mot de passe : ")
        # 3. Refaire la dérivation scrypt
        sel = base64.b64decode(entete["sel"])
        nonce = base64.b64decode(entete["nonce"])

        cle_aes = deriver_cle(mot_de_passe, sel, parametres["n"], parametres["r"], parametres["p"])

        # Reconstruire exactement le même AAD qu'à la création
        aad = json.dumps( {"entete": entete, "pseudo": self.user}, sort_keys=True, separators=(",", ":")).encode("utf-8")

        texte_chiffre = base64.b64decode(donnees["texte_chiffre"])

        # 4. Déchiffrer et vérifier le tag AES-GCM
        try:
            cle_priv_pem = dechiffrer(cle_aes, nonce, texte_chiffre, aad)
        except InvalidTag:
            raise ValueError("Mot de passe incorrect ou fichier altéré.") from None

        # Charger la clé privée en mémoire
        cle_privee = charger_cle_privee(cle_priv_pem)

        # Charger la clé publique enregistrée
        chemin_public = self.dossier_cles / f"{self.user}.pub.pem"

        with open(chemin_public, "rb") as fichier:
            cle_publique = serialization.load_pem_public_key(fichier.read())

        # Vérifier la correspondance
        if not verifier_correspondance_cles(cle_privee, cle_publique):
            raise ValueError("La clé publique ne correspond pas à la clé privée.")

        self.cle_privee = cle_privee
        self.cle_publique = cle_publique

        return cle_privee

    def enregistrer_dans_fic(self, entete, texte_chiffre):
        donnees = {
            "entete": entete,
            "pseudo": self.user,
            "texte_chiffre": base64.b64encode(texte_chiffre).decode("ascii")
        }

        with open(f"{self.dossier_cles}/{self.user}.key.enc", "w", encoding="utf-8") as fichier:
            json.dump(donnees, fichier, indent=4)

        # Exportation et enregistrement de la clé publique
        cle_pub_pem = export_pem_public(self.cle_publique)

        with open(f"{self.dossier_cles}/{self.user}.pub.pem", "wb") as fichier:
            fichier.write(cle_pub_pem)

        print("Les fichiers ont été enregistrés avec succès.")