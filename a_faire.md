# Analyse du projet et travail restant

Ce document compare l'etat actuel du projet a `proposition_projet.docx`.
Il distingue le noyau du projet, les points qui s'en ecartent et les extensions
qui peuvent rester pour plus tard.

## Resume

Le projet contient deja le coeur cryptographique du **mode A** :

- AES-256-GCM chiffre le message;
- RSA-OAEP protege la cle AES;
- RSA-PSS signe le paquet;
- le destinataire verifie la signature, refuse un compteur deja recu, puis
  dechiffre le message.

La demo est volontairement locale et simple : elle ne fait pas communiquer
deux ordinateurs. Le travail restant pour coller plus etroitement au document
concerne surtout l'AAD, la gestion durable des identites et la demonstration
de certains scenarios de menace.

## Comparaison avec la proposition

| Point de la proposition | Etat actuel | Ce qu'il reste a faire |
|---|---|---|
| Application en ligne de commande | Present dans `src/client/chat.py`. | Rien pour une demonstration locale. |
| AES-256-GCM pour chiffrer le message | Present dans `src/crypto_core/aes.py`. Une cle AES aleatoire est generee pour le message et le nonce est aleatoire. | Rien pour le chiffrement de base. |
| RSA-OAEP pour proteger la cle de session (mode A) | Present dans `src/crypto_core/rsa.py`. Les cles generees font 2048 bits. | La proposition cite aussi 4096 bits. Si cette comparaison est attendue dans le noyau remis, permettre de choisir la taille; sinon, laisser 4096 bits au benchmark optionnel. |
| RSA-PSS pour authentifier l'expediteur | Present : le paquet est signe puis la signature est verifiee avant le dechiffrement. | Montrer explicitement le rejet d'un paquet signe par une mauvaise cle dans la demo de menace. |
| Paquet avec identites, compteur, horodatage, nonce, cle protegee, texte chiffre et signature | Ces champs sont presents dans `src/protocol/packet.py`. | Le champ AAD du document n'est plus utilise dans le code. Voir la section AAD ci-dessous. |
| Rejet des paquets rejoues | Present avec le compteur dans `src/protocol/replay.py`. | La demo n'envoie qu'un message, avec compteur `1`; le compteur est garde en memoire et repart de zero au prochain lancement. Un vrai historique de conversation necessiterait un compteur croissant et un etat conserve. |
| Rejet selon compteur/nonce | Le compteur est verifie; les nonces deja vus ne sont pas conserves separement. | N'ajouter un suivi des nonces que si le cours demande explicitement de tester les deux mecanismes. Le compteur croissant suffit deja a rejeter le rejeu de ce paquet dans le fonctionnement actuel. |
| Identite RSA propre a chaque utilisateur | Deux paires RSA sont generees au lancement pour la demonstration. | Pour une messagerie reutilisable, generer les cles une seule fois et les recharger aux lancements suivants. |
| Cle privee stockee chiffree localement | Ce n'est pas implemente : les cles restent en memoire puis sont perdues. La proposition le cite dans l'architecture, mais decrit aussi le coffre-fort comme une extension. | Clarifier avec le cours si c'est attendu dans le noyau. Si oui, ajouter le stockage chiffre; sinon, le garder dans les travaux futurs. |
| Transmission du paquet | Le paquet est un objet Python transmis directement entre les fonctions de la demo. Le JSON affiche dans `chat.py` sert seulement a montrer les champs. | Pas de transport reseau dans la version actuelle, conformement au choix de garder une demo simple sans serveur. Le reseau ne devient un travail a faire que si le perimetre change. |
| Liaison des metadonnees avec AAD | Retire du code a la demande de simplification. Les metadonnees restent couvertes par RSA-PSS, mais ne sont pas passees a AES-GCM. | Pour correspondre strictement a la proposition, reconstruire une AAD identique a l'envoi et a la reception et la passer a AES-GCM. Sinon, garder son absence comme une simplification volontaire et l'expliquer dans le rapport. |

## Scenarios de menace demandes

La proposition demande de considerer un attaquant qui peut observer et modifier
les messages. Dans la demo actuelle, seul le rejeu est montre explicitement.
Comme le projet n'a plus de dossier de tests automatise, ces demonstrations
peuvent etre ajoutees directement a la demo ou expliquees avec des essais
manuels sur des paquets locaux.

1. **Falsification d'un paquet — a demontrer.** Faire une copie du paquet et
   modifier un champ signe, par exemple `texte_chiffre`. Le destinataire doit
   refuser le paquet car sa signature ne correspond plus. On peut egalement
   modifier le texte chiffre et observer le rejet par AES-GCM, mais la
   verification RSA devrait deja echouer en premier.
2. **Rejeu — deja demontre, avec une limite.** Le meme objet est recu une
   seconde fois et refuse. Cette protection ne survit pas a la fermeture du
   programme, car son compteur est conserve uniquement en memoire.
3. **Usurpation d'identite — a demontrer et a cadrer.** Signer un paquet avec
   une autre cle privee, puis le verifier avec la cle publique attendue :
   la verification doit echouer. En pratique, cela suppose que le destinataire
   possede deja la bonne cle publique. La demo cree les cles elle-meme; elle ne
   met donc pas en place de distribution ou de confiance durable des cles.
4. **Compromission ulterieure d'une cle RSA — limite du mode A.** Le mode A
   n'offre pas de confidentialite persistante (*forward secrecy*) : si un
   attaquant a conserve un paquet et obtient plus tard la cle privee RSA du
   destinataire, il peut recuperer la cle AES protegee par RSA-OAEP, puis
   dechiffrer ce paquet. On peut le montrer localement en conservant le paquet
   et en utilisant la cle privee dans la demonstration. Eviter de presenter
   cette protection contre la compromission comme deja assuree par le mode A.

## Plan conseille pour terminer une V1 simple

1. **Decider le perimetre de l'AAD.** Le DOCX la demande. Pour rester conforme,
   construire les donnees associees a partir de l'expediteur, du destinataire,
   du compteur et de l'horodatage, puis fournir exactement ces memes octets a
   AES-GCM lors du chiffrement et du dechiffrement. Sinon, consigner que l'AAD
   est retiree volontairement et que les metadonnees sont couvertes par la
   signature.
2. **Ajouter une demonstration de falsification.** Copier un paquet, modifier
   une valeur signee et verifier que `lire_message` le refuse. Cela montre
   concretement l'interet de RSA-PSS sans ajouter d'infrastructure reseau.
3. **Ajouter une demonstration d'usurpation.** Signer avec une cle differente
   de celle connue du destinataire et montrer le rejet. Expliquer que ce test
   suppose que la cle publique de confiance est deja connue.
4. **Conserver le rejeu tel quel pour la demo d'un seul message.** Si une
   conversation a plusieurs messages est souhaitee, faire incrementer le
   compteur et le garder cote reception pendant toute la conversation. Une
   sauvegarde sur disque serait une etape ulterieure.
5. **Clarifier la conservation des cles avec l'enseignant.** Le texte la place
   dans l'architecture, alors que le coffre-fort chiffre apparait aussi dans
   les extensions. Ne pas ajouter de stockage complexe avant de savoir si le
   noyau l'exige.
6. **Corriger la documentation devenue obsolete.** L'exemple de
   `src/crypto_core/README.md` passe encore une AAD aux fonctions AES, alors que
   leurs signatures actuelles ne l'acceptent plus.

Pour une V1 volontairement minimale, les decisions 1 et 5 sont les seules a
faire confirmer. Les demonstrations de falsification et d'usurpation peuvent
ensuite completer simplement l'etude des menaces, sans creer un serveur ni un
dossier de tests automatise.

## Extensions a garder pour plus tard

Ces points sont presentes dans la partie « Extension originale » ou comme
comparaisons avancees de la proposition; ils ne sont pas necessaires pour
completer le mode A minimal :

- **Mode B avec ECDHE/X25519**, signature RSA-PSS des valeurs d'echange et
  derivation d'une cle de session;
- **coffre-fort de cle privee** protege par mot de passe, derivation scrypt et
  AES-GCM;
- **tableau de bord et mesures de performance**, comparaison RSA-2048/RSA-4096
  et modes A/B, puis graphiques;
- **communication reseau**, absente de la version actuelle par choix de
  simplicite.
