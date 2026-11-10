"""Authentification : inscription, connexion, refresh, déconnexion, changement de mot de passe.

Réponses uniformes : e-mail inconnu, mauvais mot de passe et compte sans organisation
donnent le même 401 `invalid_credentials`, après le même travail (une vérification
argon2id). L'inscription répond 202 que l'e-mail soit libre ou déjà pris : elle ne révèle
pas quels comptes existent ; seul le titulaire peut ensuite se connecter.
"""

import logging
import re
import uuid

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import insert, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.responses import Response

from clearsoc_db.models import (
    AuthEventType,
    Membership,
    NotificationPreferences,
    Organization,
    User,
)
from clearsoc_db.repositories.users import find_user_for_login
from clearsoc_db.tenancy import tenant_session, user_session

from ..deps import (
    AuthServices,
    CsrfPrincipal,
    api_deps,
    auth_rate_limit,
    auth_services,
    client_ip,
)
from ..errors import ApiError, error_response
from ..security import passwords
from ..security.cookies import clear_session_cookies, set_session_cookies
from ..security.tokens import issue_access_token, keyed_digest
from ..services.auth_journal import record_auth_event
from ..services.sessions import (
    IssuedRefresh,
    RefreshState,
    consume_refresh,
    default_organization,
    expired,
    insert_refresh,
    lookup_refresh,
    revoke_after_reuse,
    revoke_families,
)

log = logging.getLogger("clearsoc.auth")
router = APIRouter(prefix="/auth", dependencies=[Depends(auth_rate_limit)])

_EMAIL = re.compile(r"[^@\s]{1,64}@[^@\s]{1,253}\.[^@\s.]{2,63}")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, populate_by_name=False)


def _email(value: str) -> str:
    normalized = value.strip().lower()
    if len(normalized) > 254 or not _EMAIL.fullmatch(normalized):
        raise ValueError("adresse e-mail invalide")
    return normalized


class RegisterBody(_Strict):
    email: str = Field(max_length=320)
    password: str = Field(min_length=passwords.MIN_LENGTH, max_length=passwords.MAX_LENGTH)
    name: str = Field(min_length=1, max_length=120)
    organization: str | None = Field(default=None, min_length=1, max_length=120)

    @field_validator("email")
    @classmethod
    def _check_email(cls, value: str) -> str:
        return _email(value)


class LoginBody(_Strict):
    email: str = Field(max_length=320)
    password: str = Field(max_length=passwords.MAX_LOGIN_LENGTH)


class LogoutBody(_Strict):
    all_sessions: bool = Field(default=False, alias="allSessions")


class PasswordBody(_Strict):
    current_password: str = Field(alias="currentPassword", max_length=passwords.MAX_LOGIN_LENGTH)
    new_password: str = Field(
        alias="newPassword", min_length=passwords.MIN_LENGTH, max_length=passwords.MAX_LENGTH
    )


INVALID_CREDENTIALS = 401, "invalid_credentials"


def _invalid_credentials() -> ApiError:
    return ApiError(*INVALID_CREDENTIALS)


def _fingerprint(auth: AuthServices, email: str) -> str:
    return keyed_digest(auth.email_key, email.strip().lower())


async def _open_session(
    request: Request,
    response: Response,
    *,
    user_id: uuid.UUID,
    organization_id: uuid.UUID,
    session: AsyncSession,
) -> None:
    """Nouvelle famille de refresh + cookies (dans la transaction de `session`)."""
    deps = api_deps(request)
    now = deps.clock()
    issued = await insert_refresh(session, deps.auth, user_id=user_id, now=now)
    access = issue_access_token(
        deps.auth.jwt_secret,
        user_id=user_id,
        organization_id=organization_id,
        session_id=issued.family_id,
        now=now,
        ttl_seconds=deps.auth.access_ttl_seconds,
    )
    set_session_cookies(
        response,
        deps.auth,
        access=access,
        refresh=issued.token,
        csrf=auth_services(request).csrf.for_session(issued.family_id),
    )


# --- Inscription --------------------------------------------------------------------------


@router.post("/register", status_code=202)
async def register(request: Request, body: RegisterBody) -> dict[str, str]:
    deps = api_deps(request)
    now = deps.clock()
    # Toujours un hachage complet, que l'e-mail soit libre ou pris : même coût.
    hashed = passwords.hash_password(body.password)
    async with deps.sessions() as session, session.begin():
        taken = await find_user_for_login(session, body.email) is not None
    if taken:
        return {"status": "accepted"}

    user_id, org_id = uuid.uuid4(), uuid.uuid4()
    try:
        async with tenant_session(deps.sessions, org_id, user_id=user_id) as session:
            await session.execute(
                insert(User).values(
                    id=user_id, name=body.name.strip(), email=body.email, hashed_password=hashed
                )
            )
            organization = body.organization or f"Équipe de {body.name.strip()}"
            await session.execute(insert(Organization).values(id=org_id, name=organization))
            await session.execute(
                insert(Membership).values(organization_id=org_id, user_id=user_id, role="owner")
            )
            await session.execute(
                insert(NotificationPreferences).values(organization_id=org_id, user_id=user_id)
            )
            await record_auth_event(
                session, AuthEventType.REGISTERED, at=now, user_id=user_id, ip=client_ip(request)
            )
    except IntegrityError:
        # Course : le même e-mail inscrit au même moment. Même réponse que « déjà pris ».
        pass
    return {"status": "accepted"}


# --- Connexion ----------------------------------------------------------------------------


@router.post("/login", status_code=204)
async def login(request: Request, body: LoginBody) -> Response:
    deps = api_deps(request)
    auth = auth_services(request)
    now = deps.clock()
    ip = client_ip(request)
    email = body.email.strip().lower()
    fingerprint = _fingerprint(auth, email)

    wait = await auth.lockout.retry_after(fingerprint, ip, now=now)
    if wait:
        return error_response(429, "too_many_attempts", {"Retry-After": str(wait)})

    async with deps.sessions() as session, session.begin():
        candidate = await find_user_for_login(session, email)
    ok = passwords.verify_password(candidate.hashed_password if candidate else None, body.password)
    if not ok or candidate is None:
        outcome = await auth.lockout.record_failure(fingerprint, ip, now=now)
        if outcome.locked_scope is not None:
            async with deps.sessions() as session, session.begin():
                await record_auth_event(
                    session,
                    AuthEventType.LOGIN_LOCKED,
                    at=now,
                    user_id=candidate.user_id if candidate else None,
                    ip=ip,
                    metadata={"scope": outcome.locked_scope, "email_fingerprint": fingerprint[:16]},
                )
        raise _invalid_credentials()

    await auth.lockout.reset_email(fingerprint)
    response = Response(status_code=204)
    async with user_session(deps.sessions, candidate.user_id) as session:
        organization_id = await default_organization(session, candidate.user_id)
        if organization_id is None:
            raise _invalid_credentials()
        if passwords.needs_rehash(candidate.hashed_password):
            await session.execute(
                update(User)
                .where(User.id == candidate.user_id)
                .values(hashed_password=passwords.hash_password(body.password))
            )
        await _open_session(
            request,
            response,
            user_id=candidate.user_id,
            organization_id=organization_id,
            session=session,
        )
        await record_auth_event(
            session, AuthEventType.LOGIN_SUCCEEDED, at=now, user_id=candidate.user_id, ip=ip
        )
    return response


# --- Refresh ------------------------------------------------------------------------------


def _session_lost(request: Request) -> Response:
    response = error_response(401, "unauthorized")
    clear_session_cookies(response, api_deps(request).auth)
    return response


@router.post("/refresh", status_code=204)
async def refresh(request: Request) -> Response:
    deps = api_deps(request)
    auth = auth_services(request)
    now = deps.clock()
    token = request.cookies.get(deps.auth.refresh_cookie)
    if not token or len(token) > 128:
        return _session_lost(request)
    state = await lookup_refresh(deps.sessions, token)
    if state is None:
        return _session_lost(request)
    if not auth.csrf.check(request, deps.auth.csrf_cookie, state.family_id):
        return error_response(403, "csrf")
    if state.revoked_at is not None or expired(state, now):
        return _session_lost(request)
    if state.used_at is not None:
        await _reuse_detected(request, state)
        return _session_lost(request)

    response = Response(status_code=204)
    issued: IssuedRefresh | None = None
    organization_id: uuid.UUID | None = None
    async with user_session(deps.sessions, state.user_id) as session:
        consumed = await consume_refresh(session, state.token_id, now=now)
        if consumed:
            organization_id = await default_organization(session, state.user_id)
        if organization_id is not None:
            issued = await insert_refresh(
                session,
                deps.auth,
                user_id=state.user_id,
                now=now,
                family_id=state.family_id,
                family_expires_at=state.family_expires_at,
            )
    if not consumed:
        # Une autre requête a consommé ce jeton entre la lecture et la mise à jour.
        await _reuse_detected(request, state)
        return _session_lost(request)
    if organization_id is None or issued is None:
        return _session_lost(request)
    set_session_cookies(
        response,
        deps.auth,
        access=issue_access_token(
            deps.auth.jwt_secret,
            user_id=state.user_id,
            organization_id=organization_id,
            session_id=state.family_id,
            now=now,
            ttl_seconds=deps.auth.access_ttl_seconds,
        ),
        refresh=issued.token,
        csrf=auth.csrf.for_session(state.family_id),
    )
    return response


async def _reuse_detected(request: Request, state: RefreshState) -> None:
    deps = api_deps(request)
    now = deps.clock()
    await revoke_after_reuse(deps.sessions, deps.redis, deps.auth, state, now=now)
    async with deps.sessions() as session, session.begin():
        await record_auth_event(
            session,
            AuthEventType.REFRESH_REUSE_DETECTED,
            at=now,
            user_id=state.user_id,
            ip=client_ip(request),
        )
    log.warning("Refresh token réutilisé : session révoquée")


# --- Déconnexion --------------------------------------------------------------------------


@router.post("/logout", status_code=204)
async def logout(
    request: Request, principal: CsrfPrincipal, body: LogoutBody | None = None
) -> Response:
    deps = api_deps(request)
    now = deps.clock()
    everywhere = body is not None and body.all_sessions
    async with user_session(deps.sessions, principal.user_id) as session:
        revoked = await revoke_families(
            session,
            deps.redis,
            deps.auth,
            now=now,
            family_ids=None if everywhere else [principal.session_id],
        )
        await record_auth_event(
            session,
            AuthEventType.LOGOUT_ALL if everywhere else AuthEventType.LOGOUT,
            at=now,
            user_id=principal.user_id,
            ip=client_ip(request),
            metadata={"sessions_revoked": len(revoked)},
        )
    response = Response(status_code=204)
    clear_session_cookies(response, deps.auth)
    return response


# --- Changement de mot de passe -----------------------------------------------------------


@router.post("/password", status_code=204)
async def change_password(
    request: Request, principal: CsrfPrincipal, body: PasswordBody
) -> Response:
    deps = api_deps(request)
    auth = auth_services(request)
    now = deps.clock()
    ip = client_ip(request)
    async with user_session(deps.sessions, principal.user_id) as session:
        row = (
            await session.execute(
                select(User.email, User.hashed_password).where(User.id == principal.user_id)
            )
        ).one()
    fingerprint = _fingerprint(auth, row.email)
    wait = await auth.lockout.retry_after(fingerprint, ip, now=now)
    if wait:
        return error_response(429, "too_many_attempts", {"Retry-After": str(wait)})
    if not passwords.verify_password(row.hashed_password, body.current_password):
        await auth.lockout.record_failure(fingerprint, ip, now=now)
        raise _invalid_credentials()

    response = Response(status_code=204)
    async with user_session(deps.sessions, principal.user_id) as session:
        await session.execute(
            update(User)
            .where(User.id == principal.user_id)
            .values(hashed_password=passwords.hash_password(body.new_password))
        )
        # Tous les refresh tokens, y compris celui de cet appareil, qui reçoit une session neuve.
        revoked = await revoke_families(session, deps.redis, deps.auth, now=now)
        await _open_session(
            request,
            response,
            user_id=principal.user_id,
            organization_id=principal.organization_id,
            session=session,
        )
        await record_auth_event(
            session,
            AuthEventType.PASSWORD_CHANGED,
            at=now,
            user_id=principal.user_id,
            ip=ip,
            metadata={"sessions_revoked": len(revoked)},
        )
    return response
