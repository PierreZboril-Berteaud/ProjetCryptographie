# Démonstrations d'attaques

Ce dossier contient une démonstration **locale et pédagogique** des scénarios
de menace du projet. Elle utilise le protocole du projet, sans réseau ni
serveur. Le mot « attaque » désigne ici des essais contrôlés sur un paquet
créé par le programme.

## Lancer la démonstration

Depuis la racine du projet, installe d'abord les dépendances :

```powershell
python -m pip install -r requirements.txt
```

Puis lance :

```powershell
python -m src.attacks.main_demo_attaque
```

Le programme crée trois paires de clés temporaires, puis un paquet valide
contenant le message « Bonjour Bob ». Chaque scénario travaille avec une copie
du paquet ou avec son propre état anti-rejeu.

## Fichiers

- `attaques_demo.py` contient une fonction par scénario.
- `main_demo_attaque.py` prépare les clés et le paquet, puis appelle les
  fonctions dans l'ordre.

## Scénarios montrés

### 1. Modifier un paquet signé

La fonction `falsification` change un octet du texte chiffré sans
changer la signature. Le destinataire doit afficher un rejet pour signature
invalide. La vérification RSA intervient avant le déchiffrement AES-GCM.

Le paquet est copié avant sa modification : le paquet original reste donc
valide pour les démonstrations suivantes.

### 2. Rejouer le même paquet

La fonction `demonstrer_rejeu` reçoit le paquet une première fois, puis
réessaie de le recevoir avec le même objet de protection : le second essai
doit être refusé.

Elle crée ensuite un nouvel objet de protection pour simuler un redémarrage.
Le paquet est alors accepté de nouveau, car le compteur anti-rejeu est
conservé uniquement en mémoire et n'est pas enregistré sur disque.

### 3. Signer avec une autre clé

La fonction `demonstrer_usurpation` signe le paquet avec la clé privée d'un
attaquant, puis demande au destinataire de vérifier cette signature avec la
clé publique attendue de l'expéditeur. La signature doit être rejetée.

Ce test suppose que le destinataire connaît déjà la clé publique attendue.
La démonstration ne met pas en place de distribution ni de vérification
durable des clés publiques.

### 4. Compromettre plus tard la clé RSA du destinataire

La fonction `demonstrer_compromission_cle` récupère la clé AES du paquet avec
la clé privée RSA du destinataire, puis déchiffre le message. Cela illustre la
limite du mode A : une personne qui aurait gardé le paquet et obtiendrait plus
tard cette clé privée pourrait retrouver le message.

Le mode A n'offre donc pas de *forward secrecy*. Dans cette démonstration, les
clés restent en mémoire et sont temporaires; le scénario illustre le principe,
pas une compromission réelle dans le temps.

## À retenir

- Une modification ordinaire du paquet est détectée par la signature avant
  AES-GCM.
- Le rejeu est bloqué pendant la vie de l'objet de protection, mais pas après
  sa réinitialisation.
- La vérification d'une signature n'établit l'identité que si la clé publique
  utilisée est bien celle de l'expéditeur attendu.
- Le chiffrement RSA-OAEP du mode A ne protège pas les anciens paquets contre
  une compromission ultérieure de la clé privée du destinataire.
