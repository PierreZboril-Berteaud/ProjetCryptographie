# Démonstrations d'attaques (`attacks/`)

## Lancer la démonstration réseau

Après avoir préparé les coffres et démarré Bob, lancez Mallory depuis la racine
du dépôt, puis Alice dans un autre terminal :

```powershell
python -m src.attacks.attacker falsification
```

Le [guide réseau](../src/network/README.md) décrit les commandes et les autres
modes disponibles. Chaque lancement traite un paquet.

## `attacker.py` — scénarios et fonctions

### Falsification

`falsifier_texte_chiffre_json(donnees)` change un bit de `texte_chiffre`
dans le paquet JSON, sans mettre à jour la signature.

**Résultat attendu :** `lire_message` vérifie d'abord RSA-PSS et refuse le
paquet avec une erreur de signature invalide. Cette démonstration représente
une modification que Mallory peut faire.

### Rejeu

Mallory transmet le même paquet deux fois. Le premier passage est accepté et
enregistre le compteur ; le second est refusé tant que Bob conserve son état.

### Usurpation d'identité

`signer_paquet_avec_nouvelle_cle(...)` remplace la signature du paquet par une signature
faite avec la clé privée d'une autre personne. Le récepteur vérifie toujours
avec la clé publique d'Alice et refuse la signature.

Ce scénario suppose que Bob possède déjà la bonne clé publique d'Alice. Il ne
démontre pas la distribution fiable des clés.

### Compromission ultérieure de clé

Le mode `compromission` demande volontairement le mot de passe de Bob pour
ouvrir son coffre, puis utilise sa clé privée RSA pour lire le texte.

Cela illustre l'absence de *forward secrecy* : si une personne a enregistré
les anciens paquets et obtient plus tard la clé privée RSA du destinataire,
elle peut déchiffrer ces paquets.

### Fonctions auxiliaires du relais

| Fonction | Utilisation |
|---|---|
| `falsifier_texte_chiffre_json(donnees)` | Décode le texte chiffré Base64 du dictionnaire JSON, inverse un bit, puis le réencode. |
| `signer_paquet_avec_nouvelle_cle(paquet)` | Copie le paquet, crée une clé RSA temporaire et signe avec cette nouvelle clé, pour la démonstration d'usurpation réseau. |
| `dechiffrer_avec_cle_compromise(paquet, cle_privee_destinataire)` | Récupère la clé AES par RSA-OAEP puis déchiffre le message. |
