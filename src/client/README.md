# Demonstration locale

Depuis la racine du projet, lancer `python -m src.client.chat`.

Le programme demande les noms de l'expediteur et du destinataire, puis le
message. Il cree les cles, chiffre et signe le paquet, puis le verifie et le
dechiffre dans le meme processus.

Les cles ne sont pas sauvegardees et disparaissent a la fin de la demo.
