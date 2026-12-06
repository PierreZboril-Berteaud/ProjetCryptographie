# Primitives cryptographiques

- `aes.py`: chiffre et dechiffre avec AES-GCM.
- `rsa.py`: cree les cles RSA, protege la cle AES avec RSA-OAEP et signe
  les paquets avec RSA-PSS.

```python
from src.crypto_core.aes import chiffrer, dechiffrer, generer_cle_aes

cle = generer_cle_aes()
nonce, chiffre = chiffrer(cle, b"bonjour", b"expediteur=sender")
texte = dechiffrer(cle, nonce, chiffre, b"expediteur=sender")
```
