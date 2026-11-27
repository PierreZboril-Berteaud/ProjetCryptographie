# Documentation du projet

Bienvenue dans la documentation de la messagerie hybride. Elle explique le
fonctionnement du code et les commandes de démonstration, sans supposer de
connaissances préalables en cryptographie.

## Parcours conseillé

1. Lire [l'architecture et le protocole](protocole.md) pour comprendre le
   chemin d'un message d'Alice à Bob.
2. Consulter [les primitives cryptographiques](cryptographie.md) pour
   comprendre AES-GCM, RSA-OAEP, RSA-PSS et Scrypt.
3. Lire [le coffre de clés](keystore.md) pour comprendre le stockage protégé
   d'une clé privée.
4. Suivre [la démonstration réseau](network.md) pour lancer Alice, Mallory et
   Bob dans trois terminaux.
5. Explorer [les démonstrations d'attaques](attacks.md) pour comprendre les
   scénarios contrôlés et leurs résultats attendus.
6. Utiliser [la référence du paquet](paquet.md) pour le détail de chaque champ.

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
| `src/attacks/attaques_demo.py` | [Description de chaque scénario](attacks.md#attaques_demopy--scénarios-et-fonctions) |
| `src/attacks/main_demo_attaque.py` | [Lancement des scénarios locaux](attacks.md#main_demo_attaquepy--lancement) |
| `src/network/client.py` | [Client Alice](network.md#clientpy--alice) |
| `src/network/attacker.py` | [Relais Mallory et ses modes](network.md#attackerpy--mallory) |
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

Le réseau est une démonstration locale sur `127.0.0.1`, pas une messagerie
Internet prête à être déployée. Les limites importantes sont résumées dans
[les limites de sécurité](protocole.md#limites-à-connaître).
