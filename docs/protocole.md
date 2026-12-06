# Architecture et protocole de messagerie

Cette page explique comment les modules `src/protocol/` transforment un texte
en paquet puis le reçoivent. La combinaison du **mode A** est :

- AES-256-GCM chiffre le corps du message;
- RSA-OAEP protège la clé AES pour Bob;
- RSA-PSS signe les métadonnées et les données chiffrées.

Pour les champs précis du paquet, voir [Structure du paquet](paquet.md).
Pour les paramètres et détails des algorithmes, voir
[Cryptographie](cryptographie.md).

## Vue d'ensemble

```mermaid
sequenceDiagram
    participant A as Alice
    participant M as Mallory / réseau
    participant B as Bob
    A->>A: Générer une clé AES aléatoire
    A->>A: Chiffrer le texte avec AES-GCM
    A->>A: Protéger la clé AES avec RSA-OAEP de Bob
    A->>A: Signer le paquet avec RSA-PSS
    A->>M: Envoyer le paquet
    M->>B: Transmettre, modifier ou rejouer
    B->>B: Vérifier destinataire et signature
    B->>B: Vérifier le compteur anti-rejeu
    B->>B: Déchiffrer la clé AES avec RSA
    B->>B: Vérifier le tag AES-GCM et lire le texte
```

## `mode_a.py` — création et réception

### `creer_message(...)`

Cette fonction construit un message authentifié et chiffré.

1. Elle refuse le texte vide et un compteur inférieur à `1`.
2. Elle encode le texte en UTF-8.
3. Elle génère une clé AES aléatoire de 256 bits et un nonce AES-GCM de 12
   octets.
4. AES-GCM chiffre le contenu. Le résultat inclut le tag d'authentification.
5. RSA-OAEP chiffre la clé AES avec la clé publique du destinataire.
6. Les métadonnées, le nonce, la clé enveloppée et le corps chiffré forment un
   paquet.
7. RSA-PSS signe les champs du paquet avec la clé privée de l'expéditeur.

La clé AES est une clé de session propre à ce message. Elle n'est pas envoyée
en clair.

### `lire_message(...)`

La réception procède dans cet ordre :

1. compare le destinataire du paquet au nom de l'utilisateur courant;
2. vérifie la signature avec la clé publique de l'expéditeur attendu;
3. vérifie que le compteur est strictement supérieur au dernier accepté pour
   cette conversation;
4. déchiffre la clé AES enveloppée avec la clé privée du destinataire;
5. déchiffre et authentifie le corps avec AES-GCM;
6. mémorise le compteur seulement si toutes les étapes ont réussi;
7. décode le texte UTF-8 et le renvoie.

Une modification d'un champ signé est donc généralement détectée avant le
déchiffrement. Si AES-GCM ne peut pas valider le tag, la fonction transforme
`InvalidTag` en une erreur `ValueError` explicite.

## `packet.py` — paquet et données signées

La classe `Paquet` transporte :

- `expediteur`, `destinataire`, `compteur` et `horodatage`;
- `nonce`, `cle_session_chiffree` et `texte_chiffre`;
- `signature`.

`champs_signes()` prépare les métadonnées publiques. `donnees_a_signer()`
ajoute les champs binaires encodés en Base64, puis les sérialise par
`encoder_similaire()`. Ce dernier trie les clés JSON et élimine les espaces
variables : le même contenu donne ainsi les mêmes octets à la signature et à
sa vérification.

La signature n'inclut pas le champ `signature` lui-même. Voir
[Structure du paquet](paquet.md) pour le type, le rôle et la visibilité de
chaque champ.

## `mode_b.py` — session éphémère

Chaque participant génère une paire X25519 éphémère et signe son message de
handshake avec sa clé RSA-PSS. Après vérification des identités et de la
signature du pair, les deux participants dérivent une clé de session AES-256
avec HKDF-SHA-256.

Les messages utilisent AES-GCM avec un nonce aléatoire ; l'expéditeur, le
destinataire, le compteur et l'horodatage sont authentifiés comme AAD. Le
récepteur refuse un compteur déjà vu ou un nonce répété dans la session.
La fermeture écrase le tampon de la clé de session, sans garantir l'effacement
de toutes les copies en mémoire que Python ou les bibliothèques peuvent créer.

Le chat local et les benchmarks utilisent ce mode. La démonstration réseau
interactive Alice–Mallory–Bob utilise uniquement le mode A.

## `replay.py` — protection contre le rejeu

`ProtectionRejeu` maintient un dictionnaire indexé par le couple
`(expediteur, destinataire)`.

- `verifier(...)` refuse `compteur <= dernier_compteur`.
- `enregistrer(...)` met à jour le compteur après que le message a été validé
  et déchiffré.

L'état est en mémoire seulement. Il disparaît à l'arrêt du processus. Le client
réseau fixe son compteur à `1`; il peut donc envoyer un message dans la vie
d'un serveur Bob, mais les messages suivants avec ce même compteur seront
refusés.

## Où intervient chaque primitive?

| Besoin | Mécanisme | Module |
|---|---|---|
| Garder le texte secret | AES-256-GCM | `crypto_core/aes.py` |
| Permettre à Bob de retrouver la clé de session | RSA-OAEP | `crypto_core/rsa.py` |
| Détecter un paquet altéré et vérifier sa provenance cryptographique | RSA-PSS | `crypto_core/rsa.py` |
| Vérifier le corps chiffré lors du déchiffrement | Tag AES-GCM | `crypto_core/aes.py` |
| Bloquer la réception répétée du même message | Compteur anti-rejeu | `protocol/replay.py` |

## Limites à connaître

- **Pas de forward secrecy :** une personne qui a conservé le paquet et obtient
  ensuite la clé privée RSA de Bob peut retrouver la clé AES des anciens
  messages.
- **État anti-rejeu non persistant :** le compteur est perdu au redémarrage.
- **Clés publiques supposées fiables :** une signature ne prouve l'identité
  que si la clé publique de vérification est bien celle d'Alice. Le projet ne
  met pas en place une autorité de certification ou un mécanisme complet de
  distribution de clés.
- **AAD absente du mode A :** les fonctions AES supportent l'AAD, mais
  `creer_message` et `lire_message` n'en fournissent pas. Les métadonnées du
  paquet sont toutefois couvertes par RSA-PSS.
- **Horodatage sans expiration :** l'heure est signée mais sa fraîcheur n'est
  pas contrôlée lors de la réception.
- **Métadonnées visibles :** le chiffrement porte sur le corps, pas sur les
  noms, le compteur, l'horodatage ou la taille approximative du message.
