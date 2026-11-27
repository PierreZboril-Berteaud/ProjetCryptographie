# Paquets et messages

- `packet.py` definit les champs du paquet et les donnees signees.
- `mode_a.py` chiffre un message avec une cle AES aleatoire protegee par
  RSA-OAEP, puis signe le paquet avec RSA-PSS.
- `replay.py` conserve le dernier compteur accepte par couple expediteur /
  destinataire en memoire.

Le recepteur verifie le destinataire et la signature, puis refuse les compteurs
deja recus avant de dechiffrer le message.

Les champs du paquet sont decrits dans `docs/paquet.md`.
