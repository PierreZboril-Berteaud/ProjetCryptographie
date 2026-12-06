# Primitives cryptographiques

Le dossier `src/crypto_core/` regroupe les opérations cryptographiques de bas
niveau. Il ne gère ni la conversation ni le transport réseau. Le protocole qui
combine ces fonctions est décrit dans [Architecture et protocole](protocole.md).

## Chiffrement hybride

```mermaid
flowchart LR
    T["Texte clair"] --> AES["AES-256-GCM<br/>clé de session aléatoire"]
    AES --> C["Texte chiffré + tag"]
    K["Clé AES"] --> OAEP["RSA-OAEP<br/>clé publique de Bob"]
    OAEP --> KC["Clé AES chiffrée"]
    C --> P["Paquet transmis"]
    KC --> P
    P --> SIGN["RSA-PSS<br/>clé privée d'Alice"]
    SIGN --> PS["Paquet + signature"]
```

Le chiffrement est **hybride** parce qu'il associe un algorithme symétrique,
efficace pour un message, et un algorithme asymétrique qui protège la
clé de session.

## `aes.py`

### AES-256-GCM

AES est symétrique : il faut la même clé secrète pour chiffrer et déchiffrer.
Le projet utilise une clé de 32 octets (256 bits). GCM ajoute
l'authentification : le déchiffrement n'accepte les données que si le tag
correspond.

| Fonction                                             | Ce qu'elle fait                                                                                   |
| ---------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `generer_cle_aes()`                                  | Produit une clé AES-256 avec le générateur de la bibliothèque `cryptography`.                     |
| `chiffrer(cle, message, aad=None)`                   | Génère un nonce aléatoire et renvoie le nonce avec le texte chiffré et son tag.                   |
| `chiffrer_avec_nonce(cle, message, nonce, aad=None)` | Chiffre en utilisant le nonce fourni; utile au coffre qui génère/stocke son nonce dans l'en-tête. |
| `dechiffrer(cle, nonce, texte_chiffre, aad=None)`    | Vérifie le tag puis renvoie les octets en clair; une authentification invalide lève `InvalidTag`. |

Le nonce fait 12 octets dans la configuration. Il n'est pas secret et doit
être unique pour chaque chiffrement réalisé avec la même clé. Dans le protocole
de messages, une nouvelle clé AES est générée pour chaque message.

### AAD

AAD signifie *Additional Authenticated Data*. Ces données restent visibles et
ne sont pas chiffrées, mais l'authentification GCM garantit qu'elles n'ont pas
été modifiées. L'AAD doit être exactement identique au chiffrement et au
déchiffrement. Le coffre de clés authentifie ainsi son en-tête et le
pseudonyme. Le mode A de messagerie n'utilise actuellement pas d'AAD.

## RSA-OAEP — protection de la clé de session

RSA utilise une paire liée :

- la **clé publique de Bob** peut servir à chiffrer;
- seule la **clé privée de Bob** correspondante permet de déchiffrer.

Le code chiffre uniquement la clé AES, pas le message entier. OAEP ajoute un
remplissage aléatoire et utilise SHA-256 avec MGF1. Ce remplissage est
nécessaire pour utiliser RSA de manière sûre pour ce type de chiffrement.

| Fonction dans `rsa.py` | Rôle |
|---|---|
| `chiffrer_cle(cle_publique, cle)` | Protège la clé de session AES avec RSA-OAEP. |
| `dechiffrer_cle(cle_privee, cle_chiffree)` | Récupère cette clé AES avec la clé privée correspondante. |

## RSA-PSS — signature

RSA-PSS est une signature numérique, pas un chiffrement. L'expéditeur signe
les octets déterministes du paquet avec sa clé privée. Bob vérifie la
signature avec la clé publique attendue. Le code utilise SHA-256, MGF1 et un
sel de longueur maximale.

| Fonction dans `rsa.py` | Rôle |
|---|---|
| `signer(cle_privee, contenu)` | Produit une signature RSA-PSS. |
| `verifier_signature(cle_publique, signature, contenu)` | Vérifie la signature et renvoie un booléen. |

La signature garantit que le contenu signé n'a pas changé depuis la création
de la signature, et que celle-ci correspond à la clé publique fournie. Elle
ne prouve pas à elle seule que cette clé est réellement celle d'Alice : cette
association doit être connue par un autre moyen.

Alice met sa signature sur le paquet avec sa clé privée. Bob vérifie cette signature avec la clé publique d'Alice. Modifier le paquet ou signer avec une autre clé entraîne un rejet.

## Scrypt — dérivation d'une clé depuis un mot de passe

`deriver_cle(mot_de_passe, sel, n, r, p)` utilise Scrypt pour produire 32
octets qui servent de clé AES-GCM au coffre de clés. Le sel est aléatoire et
stocké avec le fichier; il n'est pas secret. Les paramètres `n`, `r` et `p`
déterminent le coût de calcul et de mémoire.

Scrypt ne chiffre pas lui-même les données : il transforme le mot de passe en
clé. AES-GCM effectue ensuite le chiffrement.

le mot de passe est transformé en une clé de coffre par un calcul. Un attaquant qui essaie beaucoup de mots de passe doit refaire ce calcul pour chacun.

## Clés RSA, PEM et vérification d'une paire

`generer_cle_rsa(taille=2048)` génère une paire avec l'exposant public 65537.
Les fonctions `export_pem` et `export_pem_public` sérialisent respectivement
les clés privée et publique au format PEM. `charger_cle_privee` charge un PEM
privé. `verifier_correspondance_cles` compare les nombres publics afin de
confirmer qu'une clé publique correspond à la clé privée présentée.
