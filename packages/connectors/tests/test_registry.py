"""Registre : chaque connecteur déclare exactement ce qu'il demande, et pourquoi."""

from datetime import datetime
from typing import ClassVar

import pytest

from clearsoc_connectors.base import (
    BaseConnector,
    ConnectorContext,
    Page,
    Permission,
    PermissionReport,
    RawRecord,
)
from clearsoc_connectors.gcp import GcpConnector
from clearsoc_connectors.ingest import SourceRef
from clearsoc_connectors.registry import (
    UnknownConnector,
    check_connector,
    connector_class,
    describe_connectors,
)
from clearsoc_connectors.webhook import WebhookConnector
from clearsoc_shared.enums import Service
from clearsoc_shared.ocsf import OcsfEvent


def test_catalogue_lists_every_connector_with_its_permissions() -> None:
    catalogue = {info.service: info for info in describe_connectors()}
    assert set(catalogue) == {Service.WEBHOOK, Service.GCP, Service.GITHUB, Service.AWS}

    webhook = catalogue[Service.WEBHOOK]
    assert (webhook.mode, webhook.available, webhook.permissions) == ("push", True, ())
    assert webhook.backfill_days is None

    gcp = catalogue[Service.GCP]
    assert gcp.available is False
    assert [p.name for p in gcp.permissions] == [
        "roles/securitycenter.findingsViewer",
        "roles/logging.privateLogViewer",
    ]


def test_lookup_by_service() -> None:
    assert connector_class("webhook") is WebhookConnector
    assert connector_class(Service.GCP) is GcpConnector
    with pytest.raises(UnknownConnector):
        connector_class("salesforce")


async def test_gcp_stub_raises_not_implemented() -> None:
    connector = GcpConnector(ConnectorContext(source=None, sessions=None, redis=None))  # type: ignore[arg-type]
    with pytest.raises(NotImplementedError):
        await connector.connect()
    with pytest.raises(NotImplementedError):
        await connector.validate_permissions()
    with pytest.raises(NotImplementedError):
        connector.normalize(RawRecord("x", {}))


async def test_push_connector_cannot_be_polled() -> None:
    import uuid

    context = ConnectorContext(
        source=SourceRef(uuid.uuid4(), uuid.uuid4()),
        sessions=None,  # type: ignore[arg-type]
        redis=None,  # type: ignore[arg-type]
    )
    with pytest.raises(NotImplementedError):
        await WebhookConnector(context).poll()


class _Polling(BaseConnector):
    SERVICE: ClassVar[Service] = Service.GITHUB
    DISPLAY_NAME: ClassVar[str] = "Test"
    REQUIRED_PERMISSIONS: ClassVar[tuple[Permission, ...]] = ()

    async def connect(self) -> None: ...
    async def validate_permissions(self) -> PermissionReport:
        return PermissionReport(ok=True)

    async def fetch_page(self, *, since: datetime, cursor: str | None, backfill: bool) -> Page:
        return Page([], None)

    def normalize(self, record: RawRecord) -> OcsfEvent:
        raise NotImplementedError

    async def disconnect(self) -> None: ...


def test_polling_connector_must_declare_its_permissions() -> None:
    with pytest.raises(TypeError, match="REQUIRED_PERMISSIONS"):
        check_connector(_Polling)


def test_each_permission_must_say_why() -> None:
    class Vague(_Polling):
        REQUIRED_PERMISSIONS: ClassVar[tuple[Permission, ...]] = (Permission("repo", "accès"),)

    with pytest.raises(TypeError, match="pourquoi"):
        check_connector(Vague)


def test_incomplete_connector_is_refused() -> None:
    class Incomplete(BaseConnector):  # type: ignore[misc]
        SERVICE: ClassVar[Service] = Service.AWS
        DISPLAY_NAME: ClassVar[str] = "Incomplet"
        REQUIRED_PERMISSIONS: ClassVar[tuple[Permission, ...]] = ()

    with pytest.raises(TypeError, match="n'implémente pas"):
        check_connector(Incomplete)
