# Structure du paquet — V1

Le paquet est un objet Python `Paquet` défini dans
[`src/protocol/packet.py`](../src/protocol/packet.py). En mode réseau,
`network_utils.py` le convertit en dictionnaire JSON : les champs binaires
sont encodés en Base64 pour être transportés sous forme de texte.

| Champ | Type | Description |
|---|---|---|
| `expediteur` | texte | Nom déclaré de l'expéditeur. La confiance dépend de la clé publique utilisée pour vérifier la signature. |
| `destinataire` | texte | Compte auquel le message est destiné; comparé au compte du récepteur. |
| `compteur` | entier | Numéro de message de la conversation; utilisé contre le rejeu. |
| `horodatage` | entier | Heure Unix de création. Il est signé, mais le récepteur ne vérifie pas son âge. |
| `nonce` | octets | Nonce aléatoire de 12 octets utilisé par AES-GCM; il n'est pas secret. |
| `cle_session_chiffree` | octets | Clé AES protégée par RSA-OAEP/SHA-256 avec la clé publique du destinataire. |
| `texte_chiffre` | octets | Contenu chiffré par AES-GCM et tag d'authentification. |
| `signature` | octets | Signature RSA-PSS/SHA-256 couvrant les champs précédents, pas la signature elle-même. |

## Donnees signees

La signature couvre les métadonnées, `nonce`, `cle_session_chiffree` et
`texte_chiffre`. Elle ne couvre pas le champ `signature` lui-même. Les valeurs
binaires sont converties en Base64, puis les champs sont encodés dans un ordre
stable (clés triées, séparateurs compacts) afin que la signature puisse être
vérifiée sur les mêmes données. Voir
[le protocole de messagerie](protocole.md#packetpy--paquet-et-données-signées)
et [les détails cryptographiques](cryptographie.md).

Le récepteur vérifie le destinataire puis la signature avec la clé publique
attendue de l'expéditeur. Il vérifie ensuite le compteur, déchiffre la clé de
session et valide/déchiffre le contenu AES-GCM. Le relais réseau transporte le
paquet en JSON/Base64; la démonstration locale directe peut aussi passer
l'objet Python en mémoire.

## Lisibilité et confidentialité

Les champs `expediteur`, `destinataire`, `compteur` et `horodatage` ne sont
pas chiffrés. Le texte clair n'apparaît pas dans `texte_chiffre`, mais la
taille du champ peut donner une indication sur sa longueur. La signature
permet de détecter la modification des champs signés; elle ne cache pas leur
valeur.
