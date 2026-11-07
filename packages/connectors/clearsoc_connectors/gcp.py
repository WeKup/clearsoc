"""Connecteur GCP — stub (vague 3 de la feuille de route, D-13).

Visible dans le catalogue (« Bientôt ») mais indisponible : `POST /sources` le refusera
(422, en 2.8). Les permissions listées sont celles PRÉVUES, publiées dès maintenant pour
que le catalogue soit honnête sur ce qui sera demandé.
"""

from datetime import datetime
from typing import ClassVar

from clearsoc_shared.enums import Service
from clearsoc_shared.ocsf import OcsfEvent

from .base import BaseConnector, Page, Permission, PermissionReport, RawRecord

_NOT_YET = "Le connecteur GCP n'est pas encore disponible."


class GcpConnector(BaseConnector):
    SERVICE: ClassVar[Service] = Service.GCP
    DISPLAY_NAME: ClassVar[str] = "Google Cloud"
    AVAILABLE: ClassVar[bool] = False
    REQUIRED_PERMISSIONS: ClassVar[tuple[Permission, ...]] = (
        Permission(
            "roles/securitycenter.findingsViewer",
            "Lire les findings de Security Command Center (menaces, vulnérabilités,"
            " mauvaises configurations), sans pouvoir les modifier.",
        ),
        Permission(
            "roles/logging.privateLogViewer",
            "Lire les journaux d'audit Cloud Audit Logs (connexions, changements d'IAM,"
            " accès aux données), sans pouvoir les supprimer.",
        ),
    )

    async def connect(self) -> None:
        raise NotImplementedError(_NOT_YET)

    async def validate_permissions(self) -> PermissionReport:
        raise NotImplementedError(_NOT_YET)

    async def fetch_page(self, *, since: datetime, cursor: str | None, backfill: bool) -> Page:
        raise NotImplementedError(_NOT_YET)

    def normalize(self, record: RawRecord) -> OcsfEvent:
        raise NotImplementedError(_NOT_YET)

    async def disconnect(self) -> None:
        raise NotImplementedError(_NOT_YET)
