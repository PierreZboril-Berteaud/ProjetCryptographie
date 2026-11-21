import base64
import json


def envoyer(sock, paquet):
    """Envoie un paquet JSON suivi d'un saut de ligne."""
    data = json.dumps(paquet, ensure_ascii=False).encode("utf-8") + b"\n"
    sock.sendall(data)


def recevoir(sock):
    """Reçoit un paquet JSON jusqu'au saut de ligne."""
    data = b""
    while not data.endswith(b"\n"):
        morceau = sock.recv(4096)
        if not morceau:
            raise ConnectionError("Connexion fermée avant la fin du paquet.")
        data += morceau
    return json.loads(data.decode("utf-8"))


def paquet_vers_dict(paquet):
    """Transforme les octets du paquet en texte Base64 pour JSON."""
    return {
        "expediteur": paquet.expediteur,
        "destinataire": paquet.destinataire,
        "compteur": paquet.compteur,
        "horodatage": paquet.horodatage,
        "nonce": base64.b64encode(paquet.nonce).decode("ascii"),
        "cle_session_chiffree": base64.b64encode(
            paquet.cle_session_chiffree
        ).decode("ascii"),
        "texte_chiffre": base64.b64encode(
            paquet.texte_chiffre
        ).decode("ascii"),
        "signature": base64.b64encode(paquet.signature).decode("ascii"),
    }
