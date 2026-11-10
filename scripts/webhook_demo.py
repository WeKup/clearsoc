r"""Essayer le webhook à la main : créer une source de test, puis envoyer un appel signé.

Outil de développement (étape 2.5 : pas encore de route de création de source, elle arrive
en 2.8 avec l'authentification). Il ne sert qu'en local.

1. Créer une organisation et une source webhook (affiche l'URL et le secret, UNE fois) :

       uv run python -m scripts.webhook_demo create-source --name "Grafana"
       # lit DATABASE_API_URL (rôle clearsoc_api) et ENCRYPTION_KEY

2. Envoyer un événement signé. Le secret est lu dans une variable d'environnement, jamais
   en argument (il finirait dans l'historique du shell et la liste des processus) :

       $env:CLEARSOC_WEBHOOK_SECRET = "whsec_..."          # PowerShell
       uv run python -m scripts.webhook_demo send --url http://127.0.0.1:8000/api/v1/ingest/webhook/<id>

   Options pour voir les refus : `--replay` (envoie deux fois la même requête : 202 puis
   401), `--wrong-secret` (401), `--stale` (timestamp d'il y a 10 minutes : 401),
   `--data '{"...": ...}'` (corps JSON à envoyer).

Signature (à reproduire dans n'importe quel outil) :

    timestamp = secondes Unix actuelles, en chiffres
    signature = hex(HMAC-SHA256(secret, timestamp + "." + body))
    en-têtes  : Content-Type: application/json
                X-ClearSOC-Timestamp: <timestamp>
                X-ClearSOC-Signature: v1=<signature>

Équivalent curl (bash, avec openssl) :

    TS=$(date +%s); BODY='{"alert":"CPU élevé","host":"api-prod-1"}'
    SIG=$(printf '%s.%s' "$TS" "$BODY" \
          | openssl dgst -sha256 -hmac "$CLEARSOC_WEBHOOK_SECRET" -hex | sed 's/^.* //')
    curl -i "$URL" -H 'Content-Type: application/json' \
         -H "X-ClearSOC-Timestamp: $TS" -H "X-ClearSOC-Signature: v1=$SIG" --data-binary "$BODY"
"""

import argparse
import asyncio
import hashlib
import hmac
import json
import os
import sys
import time
import uuid

import httpx
from sqlalchemy import insert

from clearsoc_connectors.webhook import create_webhook_source
from clearsoc_db.models import Organization
from clearsoc_db.session import create_engine, create_sessionmaker
from clearsoc_db.tenancy import tenant_session
from clearsoc_shared.crypto import CredentialCipher

SECRET_ENV = "CLEARSOC_WEBHOOK_SECRET"  # noqa: S105 - nom de variable, pas sa valeur
DEFAULT_BODY = {
    "event": {
        "created_at": "2027-01-15T07:58:12Z",
        "level": "critical",
        "summary": "Taux d'erreurs 5xx supérieur à 5 % sur api-prod",
    },
    "client": {"ip": "198.51.100.23"},
}
DEFAULT_MAPPING = {
    "time": "event.created_at",
    "severity": "event.level",
    "ip": "client.ip",
    "message": "event.summary",
}


def sign(secret: str, timestamp: str, body: bytes) -> str:
    digest = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256)
    return "v1=" + digest.hexdigest()


async def create_source(name: str, base_url: str) -> None:
    engine = create_engine(os.environ["DATABASE_API_URL"], pool_size=1, max_overflow=0)
    sessions = create_sessionmaker(engine)
    cipher = CredentialCipher.from_setting(os.environ["ENCRYPTION_KEY"])
    org_id = uuid.uuid4()
    try:
        async with tenant_session(sessions, org_id) as session:
            await session.execute(insert(Organization).values(id=org_id, name="Démo webhook"))
        created = await create_webhook_source(
            sessions, cipher, org_id, name=name, field_mapping=DEFAULT_MAPPING
        )
    finally:
        await engine.dispose()
    print(f"Organisation : {org_id}")
    print(f"URL          : {base_url}/api/v1/ingest/webhook/{created.source_id}")
    print(f"Secret       : {created.secret.reveal()}")
    print("Ce secret ne sera plus affiché. Mapping :", json.dumps(DEFAULT_MAPPING))


def send(url: str, data: str | None, *, replay: bool, wrong_secret: bool, stale: bool) -> None:
    secret = os.environ.get(SECRET_ENV, "")
    if not secret:
        sys.exit(f"Variable {SECRET_ENV} absente : mettez-y le secret affiché à la création.")
    if wrong_secret:
        secret = "whsec_" + "x" * 43
    body = (data or json.dumps(DEFAULT_BODY, ensure_ascii=False)).encode()
    timestamp = str(int(time.time()) - (600 if stale else 0))
    headers = {
        "Content-Type": "application/json",
        "X-ClearSOC-Timestamp": timestamp,
        "X-ClearSOC-Signature": sign(secret, timestamp, body),
    }
    with httpx.Client(timeout=10) as client:
        for _ in range(2 if replay else 1):
            response = client.post(url, content=body, headers=headers)
            print(response.status_code, response.text)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create-source", help="crée une source webhook de test")
    create.add_argument("--name", default="Webhook de test")
    create.add_argument("--base-url", default="http://127.0.0.1:8000")
    post = commands.add_parser("send", help="envoie un événement signé")
    post.add_argument("--url", required=True)
    post.add_argument("--data", help="corps JSON (par défaut : une alerte Grafana)")
    post.add_argument("--replay", action="store_true", help="envoie deux fois la même requête")
    post.add_argument("--wrong-secret", action="store_true", help="signe avec un autre secret")
    post.add_argument("--stale", action="store_true", help="timestamp d'il y a 10 minutes")
    args = parser.parse_args()

    if args.command == "create-source":
        asyncio.run(create_source(args.name, args.base_url.rstrip("/")))
    else:
        send(
            args.url,
            args.data,
            replay=args.replay,
            wrong_secret=args.wrong_secret,
            stale=args.stale,
        )


if __name__ == "__main__":
    main()
