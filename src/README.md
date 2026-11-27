# Guide technique de `src/`

Ce guide décrit les dossiers `attacks/`, `crypto_core/`, `keystore/` et
`network/`, ainsi que les protocoles cryptographiques qu'ils utilisent.
L'implémentation principale des messages est le **mode A** :

> AES-256-GCM chiffre le message, RSA-OAEP protège la clé AES et RSA-PSS signe
> le paquet.

## Vue d'ensemble

```mermaid
flowchart LR
    A["Alice<br/>network/client.py"] -->|"paquet JSON"| M["Mallory<br/>network/attacker.py"]
    M -->|"transmission ou scénario"| B["Bob<br/>network/server.py"]
    B --> V["Vérification de signature<br/>RSA-PSS"]
    V --> R["Protection contre le rejeu<br/>compteur en mémoire"]
    R --> D["Déchiffrement de la clé AES<br/>RSA-OAEP"]
    D --> G["Authentification et déchiffrement<br/>AES-GCM"]
    C["crypto_core/"] -. primitives .-> V
    C -. primitives .-> D
    C -. primitives .-> G
    K["keystore/"] -. stockage local protégé .-> C
    X["attacks/"] -. scénarios contrôlés .-> M
```

| Dossier | Responsabilité |
|---|---|
| [`attacks/`](attacks/README.md) | Scénarios locaux de falsification, rejeu, usurpation et compromission. |
| [`crypto_core/`](crypto_core/README.md) | Primitives AES, RSA, signatures, dérivation de clé et export PEM. |
| [`keystore/`](keystore/) | Création et stockage local d'une clé privée chiffrée par mot de passe. |
| [`network/`](network/README.md) | Démonstration TCP locale Alice → Mallory → Bob. |
| [`protocol/`](protocol/README.md) | Format du paquet, création/réception du message et compteur anti-rejeu. |
| [`config/config_securite.py`](config/config_securite.py) | Tailles de clés, nonce, paramètres Scrypt et profils. |

## Message en mode A : déroulement complet

### Schéma d'envoi et de réception

```mermaid
sequenceDiagram
    participant A as Alice
    participant M as Mallory / réseau
    participant B as Bob
    A->>A: Générer une clé AES-256 aléatoire
    A->>A: Chiffrer le texte avec AES-GCM et un nonce
    A->>A: Chiffrer la clé AES avec la clé publique RSA de Bob (OAEP)
    A->>A: Signer les métadonnées et les données chiffrées (RSA-PSS)
    A->>M: Envoyer le paquet
    M->>B: Transmettre, modifier ou rejouer le paquet
    B->>B: Vérifier le destinataire
    B->>B: Vérifier la signature avec la clé publique d'Alice
    B->>B: Refuser un compteur déjà reçu
    B->>B: Récupérer la clé AES avec sa clé privée RSA (OAEP)
    B->>B: Vérifier le tag et déchiffrer avec AES-GCM
    B->>B: Enregistrer le compteur après réception réussie
```

### Création du paquet

Dans [`protocol/mode_a.py`](protocol/mode_a.py), `creer_message(...)` :

1. refuse un texte vide et un compteur inférieur à 1;
2. génère une clé AES aléatoire de 256 bits;
3. chiffre les octets UTF-8 du message avec AES-GCM et produit un nonce;
4. chiffre uniquement la clé AES avec la clé publique RSA du destinataire;
5. regroupe les métadonnées et les valeurs binaires dans un `Paquet`;
6. signe les données du paquet avec la clé privée RSA de l'expéditeur;
7. renvoie le paquet signé.

### Réception du paquet

`lire_message(...)` suit volontairement cet ordre :

1. vérifier que le paquet est destiné à l'utilisateur;
2. vérifier la signature RSA-PSS;
3. vérifier que le compteur est supérieur au dernier compteur accepté;
4. déchiffrer la clé AES avec la clé privée du destinataire;
5. authentifier et déchiffrer le texte avec AES-GCM;
6. enregistrer le compteur seulement après une réception valide.

Une modification ordinaire du paquet est donc rejetée à la vérification de
signature, avant le déchiffrement. L'erreur AES-GCM est notamment remontée si
son authentification échoue après que les contrôles précédents ont passé.

## Format et éléments du paquet

[`protocol/packet.py`](protocol/packet.py) définit les champs suivants :

| Champ | Type dans le programme | Rôle |
|---|---|---|
| `expediteur` | texte | Nom déclaré de l'expéditeur. La confiance dépend de la clé publique utilisée pour vérifier la signature. |
| `destinataire` | texte | Destinataire visé; vérifié à la réception et couvert par la signature. |
| `compteur` | entier | Numéro de message de la conversation; utilisé contre le rejeu et signé. |
| `horodatage` | entier | Heure Unix de création; signé, mais aucun contrôle d'expiration n'est effectué à la réception. |
| `nonce` | octets | Valeur nécessaire à AES-GCM; elle n'est pas secrète et est incluse dans la signature. |
| `cle_session_chiffree` | octets | Clé AES enveloppée avec RSA-OAEP et la clé publique du destinataire. |
| `texte_chiffre` | octets | Résultat AES-GCM, incluant les données chiffrées et le tag d'authentification. |
| `signature` | octets | Signature RSA-PSS des autres champs; elle ne se signe pas elle-même. |

`Paquet.donnees_a_signer()` rassemble les métadonnées et les trois champs
binaires (`nonce`, clé AES chiffrée, texte chiffré). Les octets sont encodés en
Base64, puis sérialisés en JSON de manière déterministe : clés triées, espaces
supprimés et texte UTF-8. L'émetteur et le destinataire recalculent ainsi les
mêmes octets à signer/vérifier.

## Cryptographie : explication technique et simple

### AES-256-GCM — chiffrement du message

**Technique**

- AES est un chiffrement symétrique : la même clé secrète sert à chiffrer et à
  déchiffrer.
- Ici la clé fait 32 octets (256 bits) et est générée par
  `AESGCM.generate_key`.
- GCM est un mode authentifié : il chiffre les données et calcule un tag
  permettant de détecter les altérations.
- Le nonce configuré fait 12 octets. Il accompagne le texte chiffré; il n'a
  pas besoin d'être secret. Un nonce ne doit pas être réutilisé avec la même
  clé AES.
- Les fonctions sont dans [`crypto_core/aes.py`](crypto_core/aes.py) :
  `generer_cle_aes`, `chiffrer`, `chiffrer_avec_nonce` et `dechiffrer`.
- L'argument optionnel `aad` permet d'authentifier des données sans les
  chiffrer. Le coffre-fort l'utilise pour l'en-tête et le pseudonyme; le mode A
  ne passe actuellement pas d'AAD aux appels AES-GCM.

**Simplement**

AES est comme un cadenas avec une clé secrète partagée. GCM ajoute un sceau :
si quelqu'un change le message ou le sceau, le destinataire le détecte et le
déchiffrement échoue.

### RSA-OAEP — protection de la clé AES

**Technique**

- RSA est asymétrique : la clé publique chiffre; la clé privée correspondante
  déchiffre.
- OAEP ajoute un remplissage aléatoire et utilise SHA-256 avec MGF1.
- RSA ne chiffre ici que la petite clé AES, pas le long message. Le message
  lui-même est chiffré par AES.
- Les fonctions `chiffrer_cle` et `dechiffrer_cle` sont dans
  [`crypto_core/rsa.py`](crypto_core/rsa.py).
- La génération par défaut produit une paire RSA de 2048 bits.

**Simplement**

Alice met la clé AES dans une petite boîte fermée avec le cadenas public de
Bob. Seul Bob possède la clé privée qui ouvre cette boîte. Il peut ensuite
utiliser la clé AES pour lire le message.

### RSA-PSS — signature et intégrité de l'expéditeur

**Technique**

- L'expéditeur signe les octets déterministes du paquet avec sa clé privée
  RSA.
- RSA-PSS utilise SHA-256, MGF1 et un sel de longueur maximale.
- Le destinataire vérifie la signature avec la clé publique attendue de
  l'expéditeur. La signature couvre les identités, le compteur, l'horodatage,
  le nonce, la clé AES enveloppée et le texte chiffré.
- `signer` et `verifier_signature` se trouvent dans
  [`crypto_core/rsa.py`](crypto_core/rsa.py). Une signature invalide fait
  échouer `lire_message`.

**Simplement**

Alice appose une empreinte que seule sa clé privée peut produire. Bob la
contrôle avec la clé publique d'Alice. Si le paquet a changé, ou si la
signature vient d'une autre clé, le contrôle échoue. La signature ne chiffre
pas le message.

### Scrypt — clé du coffre-fort

**Technique**

[`crypto_core/aes.py`](crypto_core/aes.py) contient aussi `deriver_cle`, qui
applique Scrypt au mot de passe, à un sel et aux paramètres `n`, `r` et `p`.
Le résultat fait 32 octets et sert de clé AES-GCM pour protéger le PEM privé
dans le coffre-fort. Scrypt est conçu pour rendre coûteuses les tentatives
massives de deviner un mot de passe.

**Simplement**

Le mot de passe n'est pas directement le cadenas du fichier. Scrypt le
transforme, avec une valeur aléatoire propre au fichier, en une clé de
chiffrement plus difficile à deviner.

## Dossier `crypto_core/`

| Fichier / fonction | Rôle |
|---|---|
| [`aes.py`](crypto_core/aes.py) | Génération de clés AES, chiffrement/déchiffrement AES-GCM, nonce fourni et dérivation Scrypt. |
| [`rsa.py`](crypto_core/rsa.py) | Génération de clés RSA, RSA-OAEP, RSA-PSS, import/export PEM et comparaison d'une paire publique/privée. |
| `generer_cle_rsa(taille=2048)` | Génère une paire de clés avec l'exposant public 65537. |
| `export_pem` / `export_pem_public` | Sérialisent respectivement les clés privée et publique au format PEM. L'export privé seul n'ajoute pas de mot de passe. |
| `charger_cle_privee` | Charge un PEM privé; le coffre-fort déchiffre son contenu avant de l'appeler. |
| `verifier_correspondance_cles` | Compare les nombres publics dérivés des clés pour vérifier qu'elles forment une paire. |

#### API AES détaillée

| Fonction | Entrées et résultat |
|---|---|
| `generer_cle_aes()` | Produit une clé AES de 32 octets avec la bibliothèque `cryptography`. |
| `chiffrer(cle, message, aad=None)` | Génère un nonce aléatoire de 12 octets, chiffre `message` et renvoie `(nonce, texte_chiffre_avec_tag)`. |
| `chiffrer_avec_nonce(cle, message, nonce, aad=None)` | Même opération, mais le nonce est fourni par l'appelant. Il doit être unique pour cette clé. |
| `dechiffrer(cle, nonce, texte_chiffre, aad=None)` | Vérifie le tag et renvoie les octets en clair; la bibliothèque lève `InvalidTag` si l'authentification échoue. |
| `deriver_cle(mot_de_passe, sel, n, r, p)` | Dérive la clé de 32 octets utilisée par le coffre-fort avec Scrypt. |

#### API RSA détaillée

| Fonction | Entrées et résultat |
|---|---|
| `chiffrer_cle(cle_publique, cle)` | RSA-OAEP chiffre la clé de session AES et renvoie des octets. |
| `dechiffrer_cle(cle_privee, cle_chiffree)` | RSA-OAEP récupère la clé AES; elle doit correspondre à la clé publique utilisée. |
| `signer(cle_privee, contenu)` | RSA-PSS signe le contenu et renvoie la signature binaire. |
| `verifier_signature(cle_publique, signature, contenu)` | Vérifie RSA-PSS et renvoie `True` ou `False` pour une signature invalide. |

Ces primitives ne gèrent pas le transport réseau ni la structure complète du
protocole. Elles sont appelées par `protocol/` ou `keystore/`.

## Dossier `keystore/`

### À quoi sert-il?

[`keystore/keystore.py`](keystore/keystore.py) fournit `KeyStore`, un coffre
local qui protège une clé privée RSA avec un mot de passe.

1. Le nom d'utilisateur est vérifié puis sert à nommer les fichiers.
2. À la création, l'utilisateur choisit un profil et entre deux fois un mot
   de passe d'au moins 14 caractères.
3. Un sel de 16 octets et un nonce de 12 octets sont générés.
4. Scrypt dérive une clé AES de 32 octets.
5. La clé privée est sérialisée en PEM puis chiffrée avec AES-GCM.
6. L'en-tête Scrypt, le sel, le nonce et le pseudonyme sont authentifiés comme
   AAD.
7. Le coffre enregistre le contenu chiffré en JSON et la clé publique en PEM.

À l'ouverture, le coffre relit les paramètres et le sel, redemande le mot de
passe, dérive la clé, vérifie le tag AES-GCM et charge le PEM. Un mauvais mot
de passe ou un fichier altéré produit l'erreur « Mot de passe incorrect ou
fichier altéré ». La clé publique enregistrée est ensuite comparée à celle
dérivée de la clé privée.

#### Méthodes principales de `KeyStore`

| Méthode | Fonction |
|---|---|
| `__init__(user, cle_priv, cle_pub)` | Valide le nom, puis ouvre le coffre existant ou crée les fichiers. |
| `existe()` | Vérifie la présence des deux fichiers; signale une erreur si un seul est présent. |
| `creer_mot_de_passe()` | Demande et confirme un mot de passe respectant la longueur minimale. |
| `creer()` | Choisit le profil Scrypt, chiffre le PEM privé et sauvegarde aussi le PEM public. |
| `ouvrir(mot_de_passe=None)` | Lit le JSON, dérive la clé, authentifie/déchiffre le PEM et vérifie la paire de clés. |
| `enregistrer_dans_fic(entete, texte_chiffre)` | Écrit le JSON privé protégé et le fichier de clé publique. |

### Fichiers produits

Pour un utilisateur `alice` :

- `cles/alice.key.enc` : JSON avec `pseudo`, `entete` (paramètres Scrypt, sel,
  nonce) et `texte_chiffre` Base64 contenant le PEM privé chiffré;
- `cles/alice.pub.pem` : clé publique, non secrète, au format PEM.

[`keystore/main.py`](keystore/main.py) est l'interface en ligne de commande
minimale : elle demande un nom, génère une paire RSA, puis crée ou ouvre le
coffre.

### Profils définis

Les valeurs viennent de [`config/config_securite.py`](config/config_securite.py).
Tous les profils utilisent `r=8`, `p=1`, un sel de 16 octets et une mémoire
maximale configurée à 256 Mio.

| Niveau | Profil | Scrypt `n` | RSA indiqué dans le profil |
|---:|---|---:|---:|
| 0 | Léger | 16 384 | 2048 bits |
| 1 | Standard | 32 768 | 2048 bits |
| 2 | Renforcé | 65 536 | 3072 bits |
| 3 | Maximum | 131 072 | 4096 bits |

**Limite de l'implémentation actuelle :** le choix du profil est utilisé pour
les paramètres Scrypt, mais `keystore/main.py` génère d'abord la paire RSA
avec la taille par défaut de 2048 bits. Le champ `rsa_bits` du profil n'est
donc pas appliqué par cette interface.

Le serveur réseau n'utilise pas `KeyStore` : ses fichiers de démonstration
`alice.key.pem` et `bob.key.pem` sont des PEM privés en clair. Il s'agit de
deux chemins de démonstration distincts.

## Dossier `network/`

### Architecture et lancement

La démo réseau utilise trois terminaux ouverts depuis la racine du dépôt :

```powershell
python -m src.network.server
python -m src.network.attacker interception
python -m src.network.client
```

Démarrer les processus dans cet ordre. Bob écoute sur `127.0.0.1:5000`,
Mallory sur `127.0.0.1:5001`; Alice envoie son paquet à Mallory.

```mermaid
flowchart LR
    A["Alice<br/>client.py"] -->|"TCP :5001<br/>JSON + Base64"| M["Mallory<br/>attacker.py"]
    M -->|"TCP :5000"| B["Bob<br/>server.py"]
    M --> I["Interception"]
    M --> F["Falsification"]
    M --> R["Rejeu"]
    M --> U["Usurpation"]
    M --> C["Compromission"]
```

### Fichiers

- [`client.py`](network/client.py) charge la clé privée PEM d'Alice et la clé
  publique PEM de Bob, demande le texte, crée le paquet et l'envoie à Mallory.
  Le compteur est actuellement fixé à `1`.
- [`attacker.py`](network/attacker.py) reçoit un JSON, applique le mode choisi
  et transmet à Bob quand le scénario prévoit une transmission.
- [`server.py`](network/server.py) prépare les clés de démonstration, écoute
  en continu, reconstruit les paquets et les passe à `lire_message`.
- [`network_utils.py`](network/network_utils.py) convertit les champs binaires
  en Base64 pour JSON et encadre les messages par un saut de ligne TCP.

Plus précisément, `paquet_vers_dict` convertit les octets de chaque champ en
Base64; `envoyer` sérialise le dictionnaire JSON en UTF-8 et ajoute `\n`;
`recevoir` accumule les blocs TCP jusqu'à cette fin de message puis analyse le
JSON. TCP est un flux d'octets, donc le saut de ligne sert ici de délimiteur
simple. `attacker.py` contient aussi `dict_vers_paquet` et
`paquet_vers_dict` pour reconstruire ou re-sérialiser l'objet `Paquet`.

### Modes de Mallory

| Mode | Action et résultat attendu |
|---|---|
| `interception` | Affiche le paquet observé puis le transmet sans changement; Bob doit l'accepter. |
| `falsification` | Modifie un octet du texte chiffré sans refaire la signature; Bob doit rejeter la signature. |
| `rejeu` | Envoie deux fois le même paquet; le premier est accepté, le second refusé par le compteur en mémoire. |
| `usurpation` | Re-signe le paquet avec une nouvelle clé privée; Bob vérifie avec la clé publique connue d'Alice et refuse. |
| `compromission` | Lit la clé privée locale de Bob et déchiffre le paquet. Ce scénario suppose explicitement que Mallory a obtenu le fichier privé. |

La démo est locale, liée à l'adresse loopback, et ne fournit ni TLS, ni
authentification du réseau, ni distribution certifiée des clés. Les clés
créées par le serveur restent sur disque sans chiffrement. Le mode
`compromission` montre une conséquence de la possession de cette clé, pas une
intrusion réalisée par le programme.

## Dossier `attacks/`

Ces fonctions sont des démonstrations pédagogiques sur des paquets contrôlés,
et non des outils d'attaque contre un service externe.

### Fonctions de `attaques_demo.py`

- `falsification(paquet, ...)` copie le paquet, inverse un bit du dernier
  octet chiffré et le présente au récepteur sans refaire la signature.
  Résultat attendu : signature invalide.
- `demontrer_rejeu(paquet, ...)` reçoit le même paquet deux fois avec un
  objet `ProtectionRejeu`, puis simule un redémarrage en recréant cet objet.
  Le rejeu est refusé dans le premier cas et accepté après réinitialisation.
- `demontrer_usurpation(...)` signe le paquet avec la clé privée de Mallory,
  puis vérifie avec la clé publique attendue d'Alice. La signature doit
  échouer.
- `demontrer_compromission_cle(...)` utilise la clé privée du destinataire
  pour récupérer la clé AES et lire un ancien message. Cela illustre
  l'absence de *forward secrecy* du mode A.
- `falsifier_texte_chiffre_json(...)` et
  `signer_paquet_avec_nouvelle_cle(...)` sont les helpers utilisés par le
  relais réseau pour falsifier un dictionnaire JSON ou remplacer sa signature.
- `dechiffrer_avec_cle_compromise(...)` est le helper du relais pour déchiffrer
  un paquet avec la clé privée compromise.

[`main_demo_attaque.py`](attacks/main_demo_attaque.py) crée des clés
temporaires, prépare un seul message Alice → Bob et lance les quatre scénarios
locaux. Les fonctions de falsification et d'usurpation travaillent sur une
copie afin de préserver le paquet valide des autres scénarios.

L'usurpation montre le rejet par la clé publique choisie pour la vérification;
elle ne résout pas la question de savoir comment cette clé publique a été
authentifiée ou distribuée. De même, la démonstration de compromission suppose
que la clé privée est déjà disponible.

## Ce que la démo protège — et ses limites

| Propriété | Mécanisme | Limite actuelle |
|---|---|---|
| Confidentialité du message | AES-GCM; clé AES enveloppée par RSA-OAEP | Une compromission ultérieure de la clé RSA du destinataire permet de lire les anciens paquets conservés. |
| Détection d'altération | RSA-PSS sur tous les champs du paquet; tag AES-GCM sur le contenu | Le destinataire doit déjà connaître la vraie clé publique de l'expéditeur. |
| Rejet du rejeu | Compteur croissant mémorisé par conversation | L'état est en mémoire seulement; le client réseau réutilise le compteur `1`. |
| Confidentialité des métadonnées | Aucune | Identités, compteur, horodatage et taille approximative du texte ne sont pas chiffrés. |
| AAD du message | Prise en charge par les fonctions AES | Non utilisée par `protocol/mode_a.py`; les champs du paquet sont néanmoins signés. |
| Transport réseau | TCP sur `127.0.0.1` pour le TP | Pas de TLS, fonctionnement mono-machine et pas de gestion de certificats. |

Pour une application réelle, il faudrait notamment une gestion de confiance des
clés, une conservation durable et correcte des compteurs, une protection des
clés privées et un transport réseau authentifié. Le mode A ne fournit pas de
confidentialité persistante (*forward secrecy*).
