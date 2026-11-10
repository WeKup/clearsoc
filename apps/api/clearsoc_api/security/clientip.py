"""IP du client, pour la limite de débit et le verrouillage par IP.

`hops = 0` (défaut) : l'IP du pair TCP, que le client ne choisit pas. `X-Forwarded-For`
est ignoré, quoi qu'il contienne.

`hops = N` : N proxys de confiance sont devant l'API, et chacun AJOUTE à droite de
`X-Forwarded-For` l'adresse de son pair. La N-ième adresse en partant de la droite est
donc celle qu'a vue le premier proxy de confiance : le vrai client. Tout ce qui est à sa
gauche a été écrit par le client lui-même et n'est jamais lu.

En cas de doute (en-tête absent, dupliqué, trop long, trop court pour N, ou une adresse mal
formée parmi celles qu'on lit), on retombe sur le pair TCP : jamais sur une valeur que le
client aurait pu choisir. Derrière un proxy, ce repli regroupe des clients sous l'IP du
proxy, ce qui est plus strict, pas plus laxiste.
"""

import ipaddress

from starlette.requests import HTTPConnection

MAX_HEADER_LENGTH = 1024


def _peer(connection: HTTPConnection) -> str:
    return connection.client.host if connection.client else "unknown"


def client_ip(connection: HTTPConnection, hops: int) -> str:
    peer = _peer(connection)
    if hops <= 0:
        return peer
    values = connection.headers.getlist("x-forwarded-for")
    if len(values) != 1 or len(values[0]) > MAX_HEADER_LENGTH:
        return peer
    entries = [entry.strip() for entry in values[0].split(",")]
    if len(entries) < hops:
        return peer
    # Les N adresses de droite ont été écrites par nos proxys : toutes doivent être valides.
    trusted = entries[-hops:]
    try:
        parsed = [ipaddress.ip_address(entry) for entry in trusted]
    except ValueError:
        return peer
    return str(parsed[0])
