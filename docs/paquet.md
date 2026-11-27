# Structure du paquet — V1

Le paquet est un objet Python contenant les champs suivants:

| Champ | Type | Description |
|---|---|---|
| `expediteur` | texte | Nom du compte qui a envoye le message |
| `destinataire` | texte | Compte auquel le message est destine |
| `compteur` | entier | Compteur croissant de la conversation |
| `horodatage` | entier | Heure Unix de creation du paquet |
| `nonce` | octets | Nonce aleatoire de 12 octets pour AES-GCM |
| `cle_session_chiffree` | octets | Cle AES protegee par RSA-OAEP/SHA-256 |
| `texte_chiffre` | octets | Texte chiffre et tag AES-GCM (fourni par la bibliotheque) |
| `signature` | octets | Signature RSA-PSS/SHA-256 des champs precedents |

## Donnees signees

La signature couvre les metadonnees, `nonce`, `cle_session_chiffree` et
`texte_chiffre`. Elle ne couvre pas le champ `signature` lui-meme. Les valeurs
binaires sont converties en Base64, puis les champs sont encodes dans un ordre
stable afin que la signature puisse etre verifiee sur les memes donnees.

Le recepteur verifie la signature avec la cle publique de l'expediteur, puis
verifie le compteur, dechiffre la cle de session et valide/dechiffre le contenu
AES-GCM. Dans la demonstration, le paquet et les deux cles restent en memoire;
aucune transmission JSON n'est implementee.
