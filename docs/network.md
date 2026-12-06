# Démonstration réseau (`network/`)

Cette démonstration fait transiter un paquet sur la machine locale à travers
un relais Mallory :

```mermaid
flowchart LR
    A["Alice<br/>client.py"] -->|"TCP 5001"| M["Mallory<br/>attacker.py"]
    M -->|"TCP 5000"| B["Bob<br/>server.py"]
    M --> F["falsification"]
    M --> R["rejeu"]
    M --> U["usurpation"]
    M --> C["compromission"]
```

Le protocole réseau est TCP sur `127.0.0.1`; le contenu du message est
chiffré et signé avant son envoi. Ce n'est pas TLS et il ne s'agit pas d'une
configuration pour un réseau public.

## Lancer en trois terminaux

Depuis la racine du dépôt, créez d'abord les coffres d'Alice et de Bob :

```powershell
python -m src.keystore.main Alice
python -m src.keystore.main Bob
```

Ouvrir ensuite trois terminaux et exécuter dans l'ordre :

```powershell
# Terminal 1
python -m src.network.server
```

```powershell
# Terminal 2 : choisir un mode pour Mallory
python -m src.attacks.attacker interception
```

```powershell
# Terminal 3
python -m src.network.client
```

Bob ouvre son coffre et écoute sur le port `5000`. Mallory écoute sur le port
`5001`. Alice ouvre son coffre, saisit le texte et l'envoie au relais.

## Modes disponibles pour Mallory

Les noms des modes à passer à `attacker.py` sont :

| Mode | Comportement |
|---|---|
| `interception` | Affiche le paquet reçu, puis le transmet à Bob sans le changer. |
| `falsification` | Change un octet du texte chiffré sans refaire la signature; Bob doit refuser le paquet. |
| `rejeu` | Envoie deux fois le paquet; le second envoi doit être refusé par le compteur anti-rejeu. |
| `usurpation` | Signe le paquet avec une clé temporaire différente; Bob vérifie avec la clé publique d'Alice et rejette. |
| `compromission` | Demande volontairement le mot de passe de Bob, ouvre son coffre et déchiffre le paquet. |

Exemple pour le rejeu :

```powershell
python -m src.attacks.attacker rejeu
```

Il faut redémarrer Mallory avant chaque message et Bob après chaque message
accepté : le relais accepte une connexion et Alice réutilise le compteur 1.

## `client.py` — Alice

`main()` :

1. ouvre le coffre d'Alice;
2. charge la clé publique de Bob;
3. demande un message;
4. appelle `creer_message(...)` avec l'identité Alice, le destinataire Bob et
   un compteur actuellement fixé à `1`;
5. transforme le paquet en dictionnaire JSON/Base64 et l'envoie à Mallory.

Le client envoie toujours `127.0.0.1:5001`.

## `attacker.py` — Mallory

`main()` parse un mode, écoute une connexion sur `127.0.0.1:5001` et reçoit
un dictionnaire JSON. Selon le choix, il le transmet, le modifie, le rejoue,
le re-signe ou tente le déchiffrement pédagogique avec la clé privée de Bob.

`dict_vers_paquet(...)` reconstruit un objet `Paquet` à partir du JSON et
décode les champs Base64. `paquet_vers_dict(...)` effectue la conversion
inverse. `transmettre(...)` ouvre une connexion vers Bob sur le port `5000`.

## `server.py` — Bob

`preparer_cles()` ouvre le coffre de Bob et charge la clé publique d'Alice.
`decoder_paquet(...)` reconstruit le paquet reçu. `main()` accepte les
connexions, appelle `lire_message(...)` et affiche le message accepté ou
l'erreur de rejet.

La protection anti-rejeu est créée au démarrage du serveur. Elle reste en
mémoire pendant ce processus; redémarrer Bob efface cet état.

## `network_utils.py` — transport et encodage

Les champs binaires ne sont pas du texte JSON. `paquet_vers_dict(...)` les
convertit donc en Base64; `envoyer(...)` sérialise le dictionnaire en UTF-8 et
ajoute un saut de ligne comme délimiteur. `recevoir(...)` lit jusqu'à cette
fin de message et analyse le JSON.

TCP transporte un flux d'octets et ne préserve pas les frontières des appels
`send`/`recv`. Le délimiteur par saut de ligne est le cadrage simple choisi
pour cette petite démonstration.

## Fichiers de clés et limites

Les clés privées sont protégées sur disque par les coffres décrits dans
[Keystore](keystore.md). Le mode `compromission` demande le mot de passe de Bob
et ne réalise pas une compromission informatique.

La démo n'inclut pas TLS, authentification distante, certificats, gestion
durable des compteurs ou distribution authentifiée de clés. N'exposez pas ces
services loopback à un réseau public.
