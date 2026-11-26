# Mini réseau local - Alice, Mallory et Bob

Cette démonstration reprend simplement la structure du TP :

```text
Alice (client) -> Mallory (attaquant/relais) -> Bob (serveur)
     port 5001                              port 5000
```

Il faut ouvrir **trois terminaux PowerShell** depuis la racine du projet.

## 1. Terminal 1 : Bob

```powershell
python -m src.network.server
```

Bob écoute sur `127.0.0.1:5000`. Au premier lancement, il crée aussi les clés
RSA locales d'Alice et de Bob dans `src/keystore/cles`.

Les fichiers créés sont `alice.key.pem`, `alice.pub.pem`, `bob.key.pem` et
`bob.pub.pem`. Les fichiers privés sont conservés sans mot de passe dans cette
démonstration locale pour rester aussi simple que possible.

## 2. Terminal 2 : Mallory

Pour intercepter puis transmettre le paquet sans le modifier :

```powershell
python -m src.network.attacker interception
```

Ou choisir un autre mode :

```powershell
python -m src.network.attacker falsification
python -m src.network.attacker rejeu
python -m src.network.attacker usurpation
python -m src.network.attacker compromission
```

Mallory écoute sur `127.0.0.1:5001`.

## 3. Terminal 3 : Alice

```powershell
python -m src.network.client
```

Alice demande le message, crée un paquet chiffré avec RSA-OAEP, AES-GCM et
RSA-PSS, puis l'envoie à Mallory.

Les fonctions de falsification, d'usurpation et de compromission sont
réutilisées depuis `src/attacks/attaques_demo.py`. Le fichier
`src/network/attacker.py` ne fait donc que recevoir le paquet, choisir le mode
et envoyer le résultat à Bob.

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

Mallory utilise la clé privée RSA locale de Bob pour déchiffrer l'ancien
paquet. Ce mode illustre qu'une compromission ultérieure de cette clé permet
de retrouver le message.

Ce mode est volontairement pédagogique : en pratique, Mallory ne devrait pas
posséder la clé privée de Bob.

## Limites

Ce réseau est local et utilise seulement TCP sur `127.0.0.1`. Il permet de
voir les scénarios, mais il n'est pas une application Internet complète.

Les clés sont temporaires et stockées localement pour simplifier le TP.
La protection contre le rejeu existe seulement tant que le serveur Bob tourne.
