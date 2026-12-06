# Mini réseau local - Alice, Mallory et Bob

Cette démonstration reprend simplement la structure du TP :

```text
Alice (client) -> Mallory (attaquant/relais) -> Bob (serveur)
     port 5001                              port 5000
```

Il faut ouvrir **trois terminaux PowerShell** depuis la racine du projet.

## Avant le premier lancement : créer les coffres

Créez une identité pour Alice et une pour Bob. Lancez chaque commande une
fois depuis la racine du dépôt :

```powershell
python -m src.keystore.main Alice
python -m src.keystore.main Bob
```

Pour chaque utilisateur, choisissez un profil de sécurité et un mot de passe.
Le minimum configuré est de deux caractères pour la démonstration ; utilisez
au moins 14 caractères en pratique. La clé privée est enregistrée dans
`src/keystore/cles/<utilisateur>.key.enc`, chiffrée avec AES-GCM à partir
d'une clé dérivée par scrypt. La clé publique est enregistrée séparément dans
`<utilisateur>.pub.pem`; elle n'est pas secrète, mais la démo suppose que ces
clés publiques locales sont celles auxquelles Alice et Bob font confiance.

Si les anciens fichiers `<utilisateur>.key.pem` et `<utilisateur>.pub.pem`
existent, la commande les migre dans le coffre et supprime l'ancien fichier de
clé privée en clair après l'enregistrement réussi. La migration conserve la
paire RSA existante; le profil choisi règle les paramètres scrypt du coffre.
Ne partagez jamais les mots de passe. Ils ne sont pas transmis sur le réseau.

## 1. Terminal 1 : Bob

```powershell
python -m src.network.server
```

Bob demande le mot de passe de son coffre au démarrage, déverrouille sa clé
privée en mémoire et écoute sur `127.0.0.1:5000`. Il charge la clé publique
d'Alice sans ouvrir le coffre d'Alice.

## 2. Terminal 2 : Mallory

Pour intercepter puis transmettre le paquet sans le modifier :

```powershell
python -m src.attacks.attacker interception
```

Ou choisir un autre mode :

```powershell
python -m src.attacks.attacker falsification
python -m src.attacks.attacker rejeu
python -m src.attacks.attacker usurpation
python -m src.attacks.attacker compromission
```

Mallory écoute sur `127.0.0.1:5001`.

## 3. Terminal 3 : Alice

```powershell
python -m src.network.client
```

Alice demande le message, crée un paquet chiffré avec RSA-OAEP, AES-GCM et
RSA-PSS, puis l'envoie à Mallory. Elle demande aussi le mot de passe de son
coffre pour déverrouiller sa clé privée. La clé publique de Bob est chargée
localement; aucune clé privée ni aucun mot de passe ne transite par Mallory.

Les transformations propres à Mallory (falsification, usurpation et
compromission) sont implémentées dans `src/attacks/attacker.py`, qui reçoit le
paquet, applique le mode choisi et transmet le résultat à Bob.

## Ordre à respecter

1. Démarrer Bob.
2. Démarrer Mallory avec le mode voulu.
3. Démarrer Alice et saisir le message.

## Modes disponibles

### `interception`

Mallory affiche le paquet observé puis le transmet à Bob sans modification.
Ce paquet doit être accepté.

### `falsification`

Mallory change un octet du texte chiffré sans mettre à jour la signature.
Bob doit afficher une signature invalide.

### `rejeu`

Mallory envoie exactement deux fois le même paquet. Le premier envoi doit être
accepté et le second refusé tant que Bob garde son compteur en mémoire.

### `usurpation`

Mallory signe le paquet avec une nouvelle clé privée. Bob vérifie avec la clé
publique attendue d'Alice et doit rejeter la signature.

### `compromission`

Ce mode demande le mot de passe de Bob et déverrouille volontairement son
coffre pour simuler, de façon contrôlée, une clé privée compromise. En mode A,
la clé permet de retrouver la clé AES du paquet. Ce n'est pas une attaque qui
casse le coffre-fort : le mot de passe est fourni volontairement pour la
démonstration.

Ce mode est volontairement pédagogique : en pratique, Mallory ne devrait pas
avoir accès au coffre ni au mot de passe de Bob.

## Limites

Ce réseau est local et utilise seulement TCP sur `127.0.0.1`. Il permet de
voir les scénarios, mais il n'est pas une application Internet complète.

Les coffres sont stockés localement. Les clés privées restent chiffrées sur
disque, mais sont déverrouillées en mémoire pendant l'exécution. La protection
contre le rejeu existe seulement tant que le serveur Bob tourne.
Alice démarre toujours avec le compteur 1 et Mallory traite un seul paquet par
lancement. Pour une nouvelle démonstration après un message accepté, redémarrez
Bob et Mallory avant de relancer Alice ; sinon Bob refusera ce compteur comme un
rejeu.

## Benchmark réseau

Pour mesurer les modes A et B sur des sockets TCP locales, avec plusieurs
tailles de messages et tailles RSA, lancer depuis la racine :

```powershell
python -m src.performance.benchmark_reseau
```

Le benchmark est un harness indépendant de cette démo interactive. Il rapporte
la latence applicative jusqu'à l'ACK, les trames applicatives relayées, le
handshake Mode B et les deux types de transport. Les métriques et les
paramètres sont expliqués dans [la documentation des benchmarks](../../docs/benchmark.md).
