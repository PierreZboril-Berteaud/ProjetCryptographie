# Messagerie hybride — projet de cryptographie

Projet pédagogique en Python qui illustre le chiffrement hybride, les
signatures, la protection contre le rejeu, l'échange de clés et plusieurs
scénarios de démonstration. Ce dépôt propose des démonstrations en mémoire,
sur un réseau local et avec un coffre de clés; ce n'est pas une messagerie
prête à être déployée sur Internet.

## Fonctionnalités implémentées

### Cryptographie

- **AES-256-GCM** chiffre les messages et authentifie leur contenu.
- **RSA-OAEP avec SHA-256** protège la clé AES de session; RSA ne chiffre pas
  directement le message.
- **RSA-PSS avec SHA-256** signe les paquets et permet au destinataire de
  vérifier l'expéditeur et l'intégrité.
- **ECDHE avec X25519** établit un secret de session éphémère dans le mode B;
  la clé de session est dérivée à partir du secret partagé.
- **Scrypt** dérive une clé depuis un mot de passe pour protéger les clés
  privées dans le coffre.

### Protocoles et démonstrations

- **Mode A** : clé AES aléatoire protégée par RSA-OAEP; paquet signé avec
  RSA-PSS. La protection anti-rejeu utilise un compteur conservé en mémoire.
- **Mode B** : handshake X25519 signé avec RSA-PSS, puis messages AES-GCM
  avec compteur et nonce contrôlés. Ce mode est implémenté dans le protocole,
  mais n'est pas intégré à la démo réseau Alice–Mallory–Bob.
- **Transport TCP local** : trois programmes représentent Alice, le relais
  Mallory et Bob; les paquets sont encodés en JSON/Base64.
- **Scénarios** : interception, falsification, rejeu, usurpation
  et compromission supposée d'une clé.
- **Coffre de clés local** : stocke une clé privée RSA chiffrée avec une clé
  dérivée par Scrypt et AES-GCM.
- **Performances** : compare les modes A et B et génère des graphiques de
  benchmark.

## Installation

Depuis la racine du dépôt, avec Python 3.10 ou plus récent :

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Si PowerShell bloque l'activation de l'environnement virtuel, vous pouvez
installer les dépendances sans l'activer :

```powershell
python -m pip install -r requirements.txt
```

## Lancer les démonstrations

Toutes les commandes suivantes sont à exécuter depuis la racine du dépôt.

### Démo simple en mémoire

```powershell
python -m src.client.chat
```

Génère des clés temporaires et permet de choisir le mode A ou B. Les messages
sont chiffrés et reçus dans le même programme, qui montre le rejet d'un rejeu.
Cette démonstration n'utilise pas les coffres.

### Démo réseau locale

Créez d'abord les coffres d'Alice et de Bob :

```powershell
python -m src.keystore.main Alice
python -m src.keystore.main Bob
```

Le minimum configuré est de deux caractères pour la démonstration ; utilisez
au moins 14 caractères en pratique. Ouvrir ensuite **trois terminaux** à la
racine du dépôt et lancer les commandes dans l'ordre indiqué.

Terminal 1 — Bob :

```powershell
python -m src.network.server
```

Terminal 2 — Mallory (choisir un mode) :

```powershell
python -m src.attacks.attacker interception
```

Modes disponibles : `interception`, `falsification`, `rejeu`, `usurpation`,
`compromission`. Démarrer une nouvelle instance de Mallory pour chaque
message.

Terminal 3 — Alice :

```powershell
python -m src.network.client
```

Alice envoie le paquet à Mallory, qui le relaie ou applique le scénario choisi.
Les services écoutent uniquement sur `127.0.0.1`. Voir le
[guide réseau](src/network/README.md) pour les détails et les limites.

### Coffre de clés

```powershell
python -m src.keystore.main
```

Demande un identifiant et un mot de passe pour créer ou ouvrir un coffre de
clé privée RSA.

### Benchmark

```powershell
python -m src.performance.benchmark
```

Compare les modes A et B avec RSA-2048, RSA-3072 et RSA-4096 et enregistre
les graphiques de résultats. Un benchmark réseau est aussi disponible avec
`python -m src.performance.benchmark_reseau`. Voir [les benchmarks](docs/benchmark.md).

## Documentation

- [Guide de la documentation](docs/README.md)
- [Protocole et modes A/B](docs/protocole.md)
- [Primitives cryptographiques](docs/cryptographie.md)
- [Démonstration réseau](docs/network.md)
- [Scénarios attaques](docs/attacks.md)
- [Coffre de clés](docs/keystore.md)
- [Structure des paquets](docs/paquet.md)
- [Configuration de sécurité](docs/configuration.md)

## Limites à connaître

Le réseau est une démonstration mono-machine, sans TLS ni distribution
authentifiée des clés. Les clés privées du réseau sont stockées dans des
coffres chiffrés et déverrouillées en mémoire. Le compteur anti-rejeu est
conservé en mémoire et disparaît au redémarrage. Le mode A n'offre pas de *forward
secrecy*; le mode B illustre un échange éphémère, mais n'est pas raccordé aux
commandes client/serveur réseau.

Pour le détail des limites et des choix de conception, consulter
[la documentation du protocole](docs/protocole.md).
