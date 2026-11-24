"""Registre des connecteurs : service → classe. Alimente `GET /connectors` (2.8) et le poller (2.6).

Ajouter un connecteur = créer sa classe et l'inscrire dans `_CONNECTORS` (voir
`docs/connector-template.md`). `check_connector` est appliqué à chaque entrée à
l'import : une déclaration incomplète casse le démarrage, pas la production.
"""

import inspect
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

import redis.asyncio as aioredis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from clearsoc_db.models import Organization, Source
from clearsoc_db.tenancy import tenant_session
from clearsoc_shared.crypto import CredentialCipher
from clearsoc_shared.enums import Service

from .aws import AwsConnector
from .base import BaseConnector, ConnectorContext, ConnectorMode, Permission
from .gcp import GcpConnector
from .github import GithubConnector
from .ingest import SourceRef
from .webhook import WebhookConnector


class UnknownConnector(LookupError):  # noqa: N818 - lu comme un état
    pass


def check_connector(cls: type[BaseConnector]) -> None:
    """Ce que chaque connecteur doit déclarer, vérifié une fois pour toutes."""
    name = cls.__name__
    if inspect.isabstract(cls):
        raise TypeError(f"{name} n'implémente pas toutes les méthodes de BaseConnector")
    for attribute in ("SERVICE", "DISPLAY_NAME", "REQUIRED_PERMISSIONS"):
        if not hasattr(cls, attribute):
            raise TypeError(f"{name} doit déclarer {attribute}")
    if cls.MODE is ConnectorMode.POLL and not cls.REQUIRED_PERMISSIONS:
        raise TypeError(f"{name} interroge une API : il doit lister ses REQUIRED_PERMISSIONS")
    for permission in cls.REQUIRED_PERMISSIONS:
        if not isinstance(permission, Permission) or not permission.name.strip():
            raise TypeError(f"{name} : permission sans nom")
        if len(permission.reason.strip()) < 20:
            raise TypeError(f"{name} : la permission {permission.name} doit expliquer pourquoi")


_CONNECTORS: Mapping[Service, type[BaseConnector]] = MappingProxyType(
    {
        Service.WEBHOOK: WebhookConnector,
        Service.AWS: AwsConnector,
        Service.GITHUB: GithubConnector,
        Service.GCP: GcpConnector,
    }
)
for _service, _cls in _CONNECTORS.items():
    check_connector(_cls)
    if _cls.SERVICE is not _service:
        raise TypeError(f"{_cls.__name__} est inscrit sous {_service}, mais déclare {_cls.SERVICE}")


def connector_class(service: Service | str) -> type[BaseConnector]:
    try:
        return _CONNECTORS[Service(service)]
    except (KeyError, ValueError):
        raise UnknownConnector("aucun connecteur pour ce service") from None


@dataclass(frozen=True)
class ConnectorInfo:
    """Ce que `GET /connectors` publie : exactement ce qu'on lit chez le client, et pourquoi."""

    service: Service
    display_name: str
    mode: ConnectorMode
    available: bool
    backfill_days: int | None
    permissions: tuple[Permission, ...]


def describe_connectors() -> list[ConnectorInfo]:
    return [
        ConnectorInfo(
            service=cls.SERVICE,
            display_name=cls.DISPLAY_NAME,
            mode=cls.MODE,
            available=cls.AVAILABLE,
            backfill_days=cls.BACKFILL_DAYS if cls.MODE is ConnectorMode.POLL else None,
            permissions=cls.REQUIRED_PERMISSIONS,
        )
        for cls in _CONNECTORS.values()
    ]


async def load_connector(
    sessions: async_sessionmaker[AsyncSession],
    redis: aioredis.Redis,
    cipher: CredentialCipher,
    organization_id: uuid.UUID,
    source_id: uuid.UUID,
) -> BaseConnector:
    """Instancie le connecteur d'une source active, credentials déchiffrées (poller, 2.6)."""
    async with tenant_session(sessions, organization_id) as session:
        source = await session.get(Source, source_id)
        salt = (
            await session.execute(
                select(Organization.entity_salt).where(Organization.id == organization_id)
            )
        ).scalar_one_or_none()
    if source is None or not source.enabled or source.is_demo:
        raise LookupError("source introuvable, désactivée ou de démo")
    cls = connector_class(source.service)
    if not cls.AVAILABLE:
        raise UnknownConnector("connecteur pas encore disponible")
    credentials = (
        cipher.read_credentials(source.credentials_encrypted)
        if source.credentials_encrypted is not None
        else {}
    )
    context = ConnectorContext(
        source=SourceRef(organization_id, source_id),
        sessions=sessions,
        redis=redis,
        credentials=credentials,
        entity_salt=salt,
        field_mapping=dict(source.field_mapping),
        sync_state=dict(source.sync_state),
    )
    return cls(context)
