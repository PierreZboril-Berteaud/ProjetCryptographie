# Démonstrations d'attaques (`attacks/`)

## Lancer la démonstration locale

Depuis la racine du dépôt :

```powershell
python -m src.attacks.main_demo_attaque
```

Le programme crée des clés temporaires, construit un paquet Alice → Bob puis
exécute les scénarios : falsification, rejeu, usurpation et
compromission de clé.

## `attaques_demo.py` — scénarios et fonctions

### Falsification

`falsification(paquet, cle_privee_destinataire, cle_publique_expediteur)`
copie le paquet et change un bit de `texte_chiffre`, sans
mettre à jour la signature.

**Résultat attendu :** `lire_message` vérifie d'abord RSA-PSS et refuse le
paquet avec une erreur de signature invalide. Cette démonstration représente
une modification que Mallory peut faire.

### Rejeu

`demontrer_rejeu(...)` fait recevoir le même paquet deux fois avec le même
objet `ProtectionRejeu`. Le premier passage est accepté et enregistre le
compteur; le second est refusé. La fonction construit ensuite un nouvel objet
pour simuler un redémarrage : l'ancien paquet est alors accepté, car l'état
anti-rejeu n'a pas été sauvegardé.

### Usurpation d'identité

`demontrer_usurpation(...)` remplace la signature du paquet par une signature
faite avec la clé privée d'une autre personne. Le récepteur vérifie toujours
avec la clé publique d'Alice et refuse la signature.

Ce scénario suppose que Bob possède déjà la bonne clé publique d'Alice. Il ne
démontre pas la distribution fiable des clés.

### Compromission ultérieure de clé

`demontrer_compromission_cle(...)` utilise la clé privée RSA de Bob pour
récupérer la clé AES du paquet puis lire le texte.

Cela illustre l'absence de *forward secrecy* : si une personne a enregistré
les anciens paquets et obtient plus tard la clé privée RSA du destinataire,
elle peut déchiffrer ces paquets.

### Fonctions auxiliaires du relais

| Fonction | Utilisation |
|---|---|
| `falsifier_texte_chiffre_json(donnees)` | Décode le texte chiffré Base64 du dictionnaire JSON, inverse un bit, puis le réencode. |
| `signer_paquet_avec_nouvelle_cle(paquet)` | Copie le paquet, crée une clé RSA temporaire et signe avec cette nouvelle clé, pour la démonstration d'usurpation réseau. |
| `dechiffrer_avec_cle_compromise(paquet, cle_privee_destinataire)` | Récupère la clé AES par RSA-OAEP puis déchiffre le message. |

## `main_demo_attaque.py` — lancement

Génère trois paires RSA temporaires : Alice, Bob et Mallory.
Il crée un seul paquet « Bonjour Bob » et appelle chaque démonstration. Les
fonctions de falsification et d'usurpation utilisent des copies pour garder
intact le paquet original destiné aux autres scénarios.
