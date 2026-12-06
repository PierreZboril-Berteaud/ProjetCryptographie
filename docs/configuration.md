# Configuration de sécurité

Les constantes se trouvent dans
[`src/config/config_securite.py`](../src/config/config_securite.py).

## Constantes

| Constante | Valeur | Utilisation |
|---|---:|---|
| `TAILLE_CLE_AES` | 32 octets | Clé AES-256; utilisée aussi comme longueur de sortie Scrypt. |
| `TAILLE_SEL` | 16 octets | Sel aléatoire ajouté au mot de passe avant la dérivation Scrypt. |
| `TAILLE_NONCE` | 12 octets | Nonce AES-GCM. |
| `MIN_CHAR_MDP` | 2 caractères | Minimum de démonstration ; 14 caractères sont recommandés en pratique. |
| `SCRYPT_MAXMEM` | 268 435 456 octets (256 Mio) | Limite de mémoire donnée à `hashlib.scrypt`. |

Le nonce et le sel ne sont pas des secrets. Ils doivent être conservés pour
pouvoir déchiffrer ou dériver la même clé.

## Profils Scrypt et RSA

| Niveau | Nom      | `scrypt_n` | `scrypt_r` | `scrypt_p` | `rsa_bits`  |
| -----: | -------- | ---------: | ---------: | ---------: | ----------: |
|      0 | Léger    |     16 384 |          8 |          1 |        2048 |
|      1 | Standard |     32 768 |          8 |          1 |        2048 |
|      2 | Renforcé |     65 536 |          8 |          1 |        3072 |
|      3 | Maximum  |    131 072 |          8 |          1 |        4096 |

`obtenir_profil(niveau)` renvoie le dictionnaire du niveau demandé et lève
`ValueError` pour un nombre hors de `0` à `3`.