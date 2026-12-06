# Documentation du projet

## Documentation par dossier et fichier

| Code | Documentation |
|---|---|
| `src/protocol/mode_a.py` | [Création et réception d'un message](protocole.md#mode_a--création-et-réception) |
| `src/protocol/packet.py` | [Structure et sérialisation du paquet](paquet.md) |
| `src/protocol/replay.py` | [Protection contre le rejeu](protocole.md#replaypy--protection-contre-le-rejeu) |
| `src/crypto_core/aes.py` | [AES-GCM, nonce, AAD et Scrypt](cryptographie.md#aes-gcm--chiffrement-authentifié) |
| `src/crypto_core/rsa.py` | [RSA-OAEP, RSA-PSS et PEM](cryptographie.md#rsa-oaep--protection-de-la-clé-de-session) |
| `src/config/config_securite.py` | [Tailles et profils de sécurité](configuration.md) |
| `src/keystore/keystore.py` | [Création et ouverture du coffre](keystore.md#keystorepy--classe-keystore) |
| `src/keystore/main.py` | [Lancement du coffre](keystore.md#mainpy--lancement) |
| `src/network/client.py` | [Client Alice](network.md#clientpy--alice) |
| `src/attacks/attacker.py` | [Relais Mallory et ses modes](network.md#attackerpy--mallory) |
| `src/network/server.py` | [Serveur Bob](network.md#serverpy--bob) |
| `src/network/network_utils.py` | [Transport JSON sur TCP](network.md#network_utilspy--transport-et-encodage) |

## Résumé en un schéma

```mermaid
flowchart LR
    A["Alice<br/>AES-GCM chiffre le message<br/>RSA-OAEP protège la clé AES<br/>RSA-PSS signe le paquet"] -->|"Paquet"| M["Mallory / relais"]
    M -->|"Transmet ou modifie"| B["Bob"]
    B --> V["Vérifie la signature"]
    V --> R["Vérifie le compteur anti-rejeu"]
    R --> D["Déchiffre la clé AES puis le message"]
```
