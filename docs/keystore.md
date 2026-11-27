# Coffre local de clés (`keystore/`)

Le coffre local permet d'enregistrer une clé privée RSA chiffrée par un mot
de passe. Il est distinct du stockage de clés de la démonstration réseau.

## Fonctionnement

```mermaid
flowchart TD
    P["Mot de passe"] --> S["Scrypt + sel + paramètres"]
    S --> K["Clé AES-256 dérivée"]
    PEM["Clé privée RSA en PEM"] --> G["AES-GCM"]
    K --> G
    H["Pseudo + paramètres + sel + nonce"] -->|"AAD authentifiée"| G
    G --> F["Fichier .key.enc "]
    PUB["Clé publique RSA"] --> FP["Fichier .pub.pem"]
```

### Création

1. Choisir un identifiant sans séparateur de chemin.
2. Choisir un niveau de sécurité, qui fournit les paramètres Scrypt.
3. Entrer et confirmer un mot de passe d'au moins 14 caractères.
4. Sérialiser la clé privée en PEM.
5. Générer un sel aléatoire de 16 octets et un nonce AES-GCM de 12 octets.
6. Dériver une clé de 32 octets avec Scrypt.
7. Chiffrer le PEM privé avec AES-GCM. Le pseudonyme et l'en-tête sont
   authentifiés comme AAD.
8. Enregistrer le contenu chiffré et la clé publique en PEM.

### Ouverture

Le coffre relit le fichier, vérifie que le pseudonyme correspond à l'identifiant
demandé, récupère les paramètres Scrypt, puis demande le mot de passe. Il
recalcule la clé AES et vérifie le tag AES-GCM. Un mauvais mot de passe ou une
altération entraîne `ValueError("Mot de passe incorrect ou fichier altéré.")`.
Après déchiffrement, le PEM privé est chargé et sa clé publique dérivée est
comparée à la clé publique enregistrée.

## `keystore.py` — classe `KeyStore`

Le constructeur `KeyStore(user, cle_priv, cle_pub)` valide le nom d'utilisateur,
choisit le dossier `src/keystore/cles`, puis ouvre un coffre existant ou crée
les fichiers.

| Méthode                                       | Responsabilité                                                                                                                    |
| --------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `existe()`                                    | Vérifie les fichiers privé/public. Si un seul existe, signale un stockage incomplet.                                              |
| `creer_mot_de_passe()`                        | Demande deux fois le mot de passe et contrôle longueur et concordance.                                                            |
| `creer()`                                     | Lit le profil, dérive la clé, chiffre le PEM privé avec AES-GCM et enregistre le coffre.                                          |
| `ouvrir(mot_de_passe=None)`                   | Déchiffre et valide le coffre, charge les clés et renvoie la clé privée. Le mot de passe peut être fourni au lieu d'être demandé. |
| `enregistrer_dans_fic(entete, texte_chiffre)` | Écrit le fichier privé protégé ainsi que la clé publique PEM.                                                                     |

## Fichiers produits

Pour l'utilisateur `alice` :

- `cles/alice.key.enc` : fichier avec `pseudo`, `entete` et
  `texte_chiffre` encodé en Base64;
- `cles/alice.pub.pem` : clé publique RSA en PEM.

La clé privée est dans le fichier sous forme chiffrée, et non dans le fichier
public. L'en-tête contient les paramètres Scrypt, le sel et le nonce. Ces
valeurs ne sont pas secrètes, mais elles sont authentifiées par AES-GCM.

## `main.py` — lancement en ligne de commande

Le script demande le nom de l'utilisateur, génère une paire RSA par défaut
de 2048 bits, puis crée un `KeyStore`. Si un coffre existe, le constructeur
l'ouvre; sinon il demande les informations de création.

Les tailles RSA déclarées dans les profils ne sont pas passées à
`generer_cle_rsa()` par ce script. Les détails et les paramètres sont dans
[Configuration de sécurité](configuration.md).

## Différence avec les clés du serveur réseau

`src/network/server.py` génère et sauvegarde des fichiers `alice.key.pem` et
`bob.key.pem` sans mot de passe pour sa démonstration. Ces fichiers ne sont pas
gérés par `KeyStore` et ne bénéficient donc pas du chiffrement par Scrypt et
AES-GCM. Le mode réseau « compromission » suppose que Mallory possède le PEM
privé de Bob afin de montrer la conséquence de cette possession.
