"""Connecteur GitHub : appels à l'API, erreurs, offres GitHub, pagination, sécurité.

Aucun appel réseau : `FakeGithub` (MockTransport) joue api.github.com. Le connecteur est le
vrai, seul l'état de la source est gardé en mémoire (`MemoryGithubConnector`) ; la
synchronisation complète avec la base et le poller est dans `test_github_sync.py`.

Ce qui est vérifié :
- un seul hôte (api.github.com, HTTPS) : ni redirection suivie, ni URL lue dans une réponse ;
- délais, taille de réponse et pagination bornés, JSON strict ;
- 401, 403, 404, 422, 429, 5xx traduits en `PermanentError` ou `TransientError` avec un message
  actionnable, sans rien de la réponse brute ;
- limite de débit de GitHub : `Retry-After` et `X-RateLimit-Reset` respectés ;
- offre GitHub insuffisante (secret scanning, journal d'audit) : la fonctionnalité est
  marquée indisponible avec un message clair, et les autres flux continuent ;
- le jeton ne sort jamais : ni dans les logs (DEBUG, tous les loggers), ni dans un message,
  ni dans un `repr`, et il n'est envoyé qu'à api.github.com.
"""

import json
import logging
from datetime import timedelta
from typing import Any

import httpx
import pytest

from clearsoc_connectors import github
from clearsoc_connectors.base import ConnectorError, PermanentError, TransientError
from clearsoc_connectors.github import (
    AUDIT_LOG_UNAVAILABLE,
    DEPENDABOT_DISABLED,
    DEPENDABOT_FORBIDDEN,
    MALFORMED_RESPONSE,
    ORGANIZATION_UNREACHABLE,
    RATE_LIMITED,
    SECRET_SCANNING_UNAVAILABLE,
    TOKEN_REJECTED,
    TOKEN_TOO_BROAD,
    UNREACHABLE,
    Feed,
    GithubConnector,
    GithubCredentials,
    InvalidGithubCredentials,
)
from clearsoc_connectors.registry import check_connector, connector_class, describe_connectors
from clearsoc_shared.enums import Service
from github_support import (
    AUDIT_LOG_PATH,
    CLASSIC_TOKEN,
    DEPENDABOT_PATH,
    FINE_GRAINED_TOKEN,
    NOW,
    ORG,
    ORG_PATH,
    SECRET_SCANNING_PATH,
    FakeGithub,
    error_body,
    fixture,
    link_next,
    memory_connector,
    reply,
    standard_github,
    walk,
)

SINCE = NOW - timedelta(days=90)


def _records(pages: list[Any]) -> list[Any]:
    return [record for page in pages for record in page.records]


def _features(connector: Any) -> dict[str, Any]:
    return dict(connector.context.sync_state.get("features") or {})


async def _connected(github_: FakeGithub, **kwargs: Any) -> Any:
    connector = memory_connector(github_, **kwargs)
    await connector.connect()
    return connector


# --- Registre et déclarations ------------------------------------------------------------


def test_registry_accepts_the_connector_and_publishes_its_permissions() -> None:
    check_connector(GithubConnector)
    assert connector_class("github") is GithubConnector
    info = next(i for i in describe_connectors() if i.service is Service.GITHUB)
    assert info.available is True
    assert info.backfill_days == 90
    names = [p.name for p in info.permissions]
    assert names == [
        "Dependabot alerts : lecture",
        "Secret scanning alerts : lecture",
        "Metadata : lecture",
        "Administration (organisation) : lecture",
    ]
    assert all("écriture" not in p.name for p in info.permissions)


def test_client_side_rate_limit_stays_below_githubs_audit_log_quota() -> None:
    # Journal d'audit : 1 750 requêtes par heure ; API REST : 5 000.
    rule = GithubConnector.RATE_LIMIT
    assert rule.max_calls * 3600 / rule.per_seconds < 1_750


# --- Credentials --------------------------------------------------------------------------


@pytest.mark.parametrize("token", [FINE_GRAINED_TOKEN, CLASSIC_TOKEN])
def test_credentials_accept_personal_access_tokens(token: str) -> None:
    credentials = GithubCredentials.parse({"organization": ORG, "token": token})
    assert credentials.token == token
    assert token not in repr(credentials)
    assert token not in str(credentials)


@pytest.mark.parametrize(
    ("raw", "field"),
    [
        ({"organization": ORG}, "token"),
        ({"organization": ORG, "token": ""}, "token"),
        ({"organization": ORG, "token": "gh" + "s_" + "a" * 36}, "token"),  # jeton d'app (1 h)
        ({"organization": ORG, "token": FINE_GRAINED_TOKEN + "\r\nX-Evil: 1"}, "token"),
        ({"organization": ORG, "token": FINE_GRAINED_TOKEN + "\n"}, "token"),
        ({"organization": ORG, "token": 42}, "token"),
        ({"token": FINE_GRAINED_TOKEN}, "organization"),
        ({"organization": "acme/../../users", "token": FINE_GRAINED_TOKEN}, "organization"),
        ({"organization": "evil.example", "token": FINE_GRAINED_TOKEN}, "organization"),
        ({"organization": "-acme", "token": FINE_GRAINED_TOKEN}, "organization"),
        ({"organization": "a" * 40, "token": FINE_GRAINED_TOKEN}, "organization"),
        ({"organization": "acme\n", "token": FINE_GRAINED_TOKEN}, "organization"),
    ],
)
def test_invalid_credentials_are_refused_without_echoing_them(
    raw: dict[str, Any], field: str
) -> None:
    with pytest.raises(InvalidGithubCredentials) as caught:
        GithubCredentials.parse(raw)
    assert caught.value.field == field
    assert FINE_GRAINED_TOKEN not in str(caught.value)


async def test_unreadable_credentials_put_the_source_in_error_with_a_clear_message() -> None:
    connector = memory_connector(standard_github(), token="not-a-token")
    with pytest.raises(PermanentError) as caught:
        await connector.connect()
    assert "jeton" in caught.value.user_message
    assert "not-a-token" not in caught.value.user_message


# --- Requêtes émises ----------------------------------------------------------------------


async def test_requests_go_to_the_github_api_only_with_the_expected_headers() -> None:
    fake = standard_github()
    connector = await _connected(fake)
    await walk(connector, since=SINCE, backfill=True)
    await connector.disconnect()

    assert fake.hosts() == {"api.github.com"}
    assert fake.paths() == [ORG_PATH, DEPENDABOT_PATH, SECRET_SCANNING_PATH, AUDIT_LOG_PATH]
    for request in fake.requests:
        assert request.url.scheme == "https"
        assert request.method == "GET"
        assert request.headers["Authorization"] == f"Bearer {FINE_GRAINED_TOKEN}"
        assert request.headers["Accept"] == "application/vnd.github+json"
        assert request.headers["X-GitHub-Api-Version"] == "2022-11-28"
        assert request.headers["User-Agent"].startswith("ClearSOC")
        assert request.content == b""


async def test_backfill_reads_open_alerts_and_poll_reads_recent_updates() -> None:
    fake = standard_github()
    connector = await _connected(fake)
    await walk(connector, since=SINCE, backfill=True)
    backfill = {r.url.path: dict(r.url.params) for r in fake.requests}
    assert backfill[DEPENDABOT_PATH] == {
        "per_page": "50",
        "state": "open",
        "sort": "updated",
        "direction": "desc",
    }
    assert backfill[SECRET_SCANNING_PATH] == {
        "per_page": "50",
        "state": "open",
        "sort": "updated",
        "direction": "desc",
    }
    assert backfill[AUDIT_LOG_PATH] == {
        "per_page": "50",
        "phrase": "created:>=2026-08-23",
        "order": "desc",
        "include": "web",
    }

    fake.requests.clear()
    await walk(connector, since=NOW - timedelta(minutes=5), backfill=False)
    poll = {r.url.path: dict(r.url.params) for r in fake.requests}
    assert poll[DEPENDABOT_PATH] == {"per_page": "50", "sort": "updated", "direction": "desc"}
    assert poll[AUDIT_LOG_PATH]["phrase"] == "created:>=2026-11-21"


async def test_backfill_yields_every_record_of_every_feed() -> None:
    connector = await _connected(standard_github())
    records = _records(await walk(connector, since=SINCE, backfill=True))
    assert [r.event_type for r in records] == [
        "github.dependabot_alert.open",
        "github.dependabot_alert.open",
        "github.dependabot_alert.open",
        "github.secret_scanning_alert.open",
        "github.secret_scanning_alert.open",
        "github.audit_log.repo_made_public",
        "github.audit_log.org",
        "github.audit_log.repo",
    ]
    assert all(entry["available"] for entry in _features(connector).values())


async def test_poll_keeps_only_what_changed_since_the_last_poll_and_stops_paging() -> None:
    since = NOW.replace(hour=1, minute=30)  # 01:30 UTC
    fake = (
        standard_github()
        .on(
            DEPENDABOT_PATH,
            reply(
                200,
                fixture("dependabot_open.json"),
                headers=link_next(DEPENDABOT_PATH, "Y3Vyc29yOjI"),
            ),
        )
        .on(SECRET_SCANNING_PATH, reply(200, fixture("secret_scanning_open.json")))
    )
    connector = await _connected(fake)
    records = _records(await walk(connector, since=since, backfill=False))
    # Dependabot : tout date d'avant 01:30 → rien, et la page suivante n'est pas demandée.
    assert fake.paths().count(DEPENDABOT_PATH) == 1
    assert [r.event_type for r in records] == [
        "github.secret_scanning_alert.open",  # 02:14
        "github.audit_log.repo_made_public",  # 02:40
        "github.audit_log.org",  # 02:00
    ]


# --- Pagination ---------------------------------------------------------------------------


async def test_pagination_follows_the_cursor_and_rebuilds_the_url_itself() -> None:
    alerts = fixture("dependabot_open.json")
    fake = standard_github().on(
        DEPENDABOT_PATH,
        reply(200, alerts[:1], headers=link_next(DEPENDABOT_PATH, "Y3Vyc29yOjE")),
        reply(200, alerts[1:2], headers=link_next(DEPENDABOT_PATH, "Y3Vyc29yOjI")),
        reply(200, alerts[2:]),
    )
    connector = await _connected(fake)
    pages = await walk(connector, since=SINCE, backfill=True)
    dependabot = [r for r in fake.requests if r.url.path == DEPENDABOT_PATH]
    assert [r.url.params.get("after") for r in dependabot] == [None, "Y3Vyc29yOjE", "Y3Vyc29yOjI"]
    assert len([r for r in _records(pages) if "dependabot" in r.event_type]) == 3
    # Le curseur est opaque pour le socle, mais JSON et stable (il est sauvegardé en base).
    for page in pages[:-1]:
        assert isinstance(json.loads(page.next_cursor), dict)


async def test_a_saved_cursor_resumes_the_right_feed_at_the_right_page() -> None:
    fake = standard_github()
    connector = await _connected(fake)
    cursor = json.dumps({"feed": "secret_scanning", "after": "Y3Vyc29yOjk", "pages": 3})
    page = await connector.fetch_page(since=SINCE, cursor=cursor, backfill=True)
    assert fake.requests[-1].url.path == SECRET_SCANNING_PATH
    assert fake.requests[-1].url.params["after"] == "Y3Vyc29yOjk"
    assert json.loads(page.next_cursor or "{}")["feed"] == "audit_log"


@pytest.mark.parametrize(
    "cursor",
    [
        "pas du json",
        json.dumps({"feed": "billing", "after": "x"}),
        json.dumps({"feed": "dependabot", "after": "https://evil.example/"}),
        json.dumps({"feed": "dependabot", "after": "a" * 5_000}),
        json.dumps({"feed": "dependabot", "pages": -1}),
        json.dumps(["dependabot"]),
    ],
)
async def test_a_corrupted_cursor_restarts_cleanly_instead_of_being_trusted(cursor: str) -> None:
    fake = standard_github()
    connector = await _connected(fake)
    await connector.fetch_page(since=SINCE, cursor=cursor, backfill=True)
    assert fake.requests[-1].url.path == ORG_PATH
    assert fake.hosts() == {"api.github.com"}


async def test_pagination_is_bounded_per_feed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(github, "MAX_PAGES_PER_FEED", 3)
    endless = reply(
        200, fixture("dependabot_open.json")[:1], headers=link_next(DEPENDABOT_PATH, "bW9yZQ")
    )
    fake = standard_github().on(DEPENDABOT_PATH, endless)
    connector = await _connected(fake)
    await walk(connector, since=SINCE, backfill=True)
    assert fake.paths().count(DEPENDABOT_PATH) == 3
    assert fake.paths()[-1] == AUDIT_LOG_PATH  # les autres flux sont lus quand même


@pytest.mark.parametrize(
    "link",
    [
        '<https://evil.example/orgs/acme-corp/dependabot/alerts?after=abc>; rel="next"',
        '<http://api.github.com/orgs/acme-corp/dependabot/alerts?after=abc>; rel="next"',
        '<https://api.github.com.evil.example/x?after=abc>; rel="next"',
        '<https://api.github.com:8443/orgs/acme-corp/dependabot/alerts?after=abc>; rel="next"',
        '<https://user@api.github.com/orgs/acme-corp/dependabot/alerts?after=abc>; rel="next"',
        '<https://api.github.com/orgs/acme-corp/dependabot/alerts?after=a&after=b>; rel="next"',
        "<" + "https://api.github.com/" + "x" * 10_000 + '>; rel="next"',
    ],
)
async def test_a_hostile_link_header_is_never_followed(link: str) -> None:
    fake = standard_github().on(
        DEPENDABOT_PATH, reply(200, fixture("dependabot_open.json"), headers={"Link": link})
    )
    connector = await _connected(fake)
    await walk(connector, since=SINCE, backfill=True)
    assert fake.hosts() == {"api.github.com"}
    assert fake.paths().count(DEPENDABOT_PATH) == 1


async def test_link_on_the_numeric_organization_path_is_accepted() -> None:
    # GitHub écrit souvent ses liens avec l'identifiant numérique de l'organisation.
    alerts = fixture("dependabot_open.json")
    link = '<https://api.github.com/organizations/9919/dependabot/alerts?after=Y3VyOjE>; rel="next"'
    fake = standard_github().on(
        DEPENDABOT_PATH, reply(200, alerts[:1], headers={"Link": link}), reply(200, alerts[1:])
    )
    connector = await _connected(fake)
    await walk(connector, since=SINCE, backfill=True)
    dependabot = [r for r in fake.requests if r.url.path == DEPENDABOT_PATH]
    assert [r.url.params.get("after") for r in dependabot] == [None, "Y3VyOjE"]


# --- Un seul hôte, pas de redirection, réponses bornées -----------------------------------


async def test_a_url_outside_the_allowlist_is_refused_before_any_request() -> None:
    fake = standard_github()
    connector = await _connected(fake)
    for url in ("https://evil.example/x", "http://api.github.com/orgs", "https://169.254.169.254/"):
        with pytest.raises(ConnectorError):
            await connector._get(url, {})
    assert fake.requests == []


async def test_redirects_are_never_followed() -> None:
    fake = standard_github().on(
        ORG_PATH, httpx.Response(302, headers={"Location": "https://evil.example/steal"})
    )
    connector = await _connected(fake)
    with pytest.raises(TransientError) as caught:
        await connector.fetch_page(since=SINCE, cursor=None, backfill=True)
    assert caught.value.user_message == MALFORMED_RESPONSE
    assert fake.hosts() == {"api.github.com"}


async def test_an_announced_oversized_response_is_refused_without_reading_it() -> None:
    read: list[int] = []

    class Body(httpx.AsyncByteStream):
        async def __aiter__(self) -> Any:
            read.append(1)
            yield b"[]"

    fake = standard_github().on(
        DEPENDABOT_PATH,
        httpx.Response(200, headers={"Content-Length": str(10**9)}, stream=Body()),
    )
    connector = await _connected(fake)
    with pytest.raises(ConnectorError):
        await walk(connector, since=SINCE, backfill=True)
    assert read == []


async def test_a_streamed_response_is_cut_at_the_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(github, "MAX_RESPONSE_BYTES", 1_000)
    chunks: list[int] = []

    class Body(httpx.AsyncByteStream):
        async def __aiter__(self) -> Any:
            for _ in range(1_000):
                chunks.append(1)
                yield b"x" * 100

    fake = standard_github().on(DEPENDABOT_PATH, httpx.Response(200, stream=Body()))
    connector = await _connected(fake)
    with pytest.raises(ConnectorError):
        await walk(connector, since=SINCE, backfill=True)
    assert len(chunks) <= 11


def test_timeouts_are_set_on_the_client() -> None:
    timeout = github.REQUEST_TIMEOUT
    assert timeout.connect is not None
    assert timeout.connect <= 10
    assert timeout.read is not None
    assert timeout.read <= 30
    assert timeout.pool is not None


@pytest.mark.parametrize(
    "error",
    [
        httpx.ConnectTimeout("t"),
        httpx.ReadTimeout("t"),
        httpx.ConnectError("c"),
        httpx.RemoteProtocolError("p"),
    ],
)
async def test_network_failures_are_transient(error: Exception) -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise error

    connector = await _connected(standard_github().on(ORG_PATH, fail))
    with pytest.raises(TransientError) as caught:
        await connector.fetch_page(since=SINCE, cursor=None, backfill=True)
    assert caught.value.user_message == UNREACHABLE


@pytest.mark.parametrize(
    "body",
    [
        b"<html>Unicorn</html>",
        b'[{"number": 1, "number": 2}]',  # clé dupliquée
        b"[NaN]",
        b'{"message": "ok"}',  # un objet là où une liste est attendue
        b"\xff\xfe[]",
        b"[" * 100_000,
        json.dumps([{}] * 101).encode(),  # plus d'éléments que demandé
    ],
)
async def test_malformed_responses_are_transient_errors(body: bytes) -> None:
    fake = standard_github().on(
        DEPENDABOT_PATH,
        httpx.Response(200, content=body, headers={"Content-Type": "application/json"}),
    )
    connector = await _connected(fake)
    with pytest.raises(TransientError) as caught:
        await walk(connector, since=SINCE, backfill=True)
    assert caught.value.user_message == MALFORMED_RESPONSE


async def test_a_malformed_element_is_kept_for_rejection_not_fatal() -> None:
    fake = standard_github().on(DEPENDABOT_PATH, reply(200, ["pas un objet", 42]))
    connector = await _connected(fake)
    records = _records(await walk(connector, since=SINCE, backfill=True))
    malformed = [r for r in records if r.event_type == "github.malformed"]
    assert len(malformed) == 2
    for record in malformed:
        with pytest.raises(ValueError, match=r".+"):
            connector.normalize(record)


# --- Statuts HTTP --------------------------------------------------------------------------


async def test_revoked_token_is_a_permanent_error_with_an_actionable_message() -> None:
    connector = await _connected(
        standard_github().on(ORG_PATH, reply(401, error_body("bad_credentials")))
    )
    with pytest.raises(PermanentError) as caught:
        await walk(connector, since=SINCE, backfill=True)
    assert caught.value.user_message == TOKEN_REJECTED
    assert "Bad credentials" not in caught.value.user_message


async def test_unknown_organization_is_a_permanent_error() -> None:
    connector = await _connected(
        standard_github().on(ORG_PATH, reply(404, error_body("not_found")))
    )
    with pytest.raises(PermanentError) as caught:
        await walk(connector, since=SINCE, backfill=True)
    assert caught.value.user_message == ORGANIZATION_UNREACHABLE


@pytest.mark.parametrize(
    ("status", "message"),
    [(403, DEPENDABOT_FORBIDDEN), (404, ORGANIZATION_UNREACHABLE), (422, DEPENDABOT_DISABLED)],
)
async def test_dependabot_is_the_guaranteed_feed_its_refusal_is_an_error(
    status: int, message: str
) -> None:
    fake = standard_github().on(DEPENDABOT_PATH, reply(status, error_body("plan")))
    connector = await _connected(fake)
    with pytest.raises(PermanentError) as caught:
        await walk(connector, since=SINCE, backfill=True)
    assert caught.value.user_message == message


@pytest.mark.parametrize("status", [403, 404, 422])
async def test_secret_scanning_missing_from_the_plan_degrades_cleanly(status: int) -> None:
    fake = standard_github().on(SECRET_SCANNING_PATH, reply(status, error_body("plan")))
    connector = await _connected(fake)
    records = _records(await walk(connector, since=SINCE, backfill=True))
    # Les autres flux continuent : Dependabot et le journal d'audit sont lus.
    assert {r.event_type.split(".")[1] for r in records} == {"dependabot_alert", "audit_log"}
    features = _features(connector)
    assert features[Feed.SECRET_SCANNING] == {
        "available": False,
        "message": SECRET_SCANNING_UNAVAILABLE,
    }
    assert features[Feed.DEPENDABOT]["available"] is True
    assert "offre GitHub" in SECRET_SCANNING_UNAVAILABLE
    assert "Advanced Security" not in json.dumps(features)


@pytest.mark.parametrize("status", [403, 404])
async def test_audit_log_outside_enterprise_cloud_degrades_cleanly(status: int) -> None:
    fake = standard_github().on(AUDIT_LOG_PATH, reply(status, error_body("not_found")))
    connector = await _connected(fake)
    records = _records(await walk(connector, since=SINCE, backfill=True))
    assert len(records) == 5
    assert _features(connector)[Feed.AUDIT_LOG] == {
        "available": False,
        "message": AUDIT_LOG_UNAVAILABLE,
    }
    assert "Enterprise Cloud" in AUDIT_LOG_UNAVAILABLE


async def test_a_feature_that_becomes_available_again_clears_its_notice() -> None:
    fake = standard_github().on(AUDIT_LOG_PATH, reply(404, error_body("not_found")))
    connector = await _connected(fake)
    await walk(connector, since=SINCE, backfill=True)
    assert _features(connector)[Feed.AUDIT_LOG]["available"] is False
    fake.on(AUDIT_LOG_PATH, reply(200, fixture("audit_log.json")))
    await walk(connector, since=SINCE, backfill=False)
    assert _features(connector)[Feed.AUDIT_LOG] == {"available": True, "message": None}


async def test_feature_state_is_written_only_when_it_changes() -> None:
    fake = standard_github().on(AUDIT_LOG_PATH, reply(404, error_body("not_found")))
    connector = await _connected(fake)
    await walk(connector, since=SINCE, backfill=True)
    writes = len(connector.updates)
    await walk(connector, since=SINCE, backfill=False)
    assert len(connector.updates) == writes


@pytest.mark.parametrize("status", [500, 502, 503, 504])
async def test_server_errors_are_transient(status: int) -> None:
    connector = await _connected(standard_github().on(DEPENDABOT_PATH, reply(status)))
    with pytest.raises(TransientError) as caught:
        await connector.fetch_page(
            since=SINCE, cursor=json.dumps({"feed": "dependabot"}), backfill=True
        )
    assert caught.value.user_message == UNREACHABLE


# --- Limite de débit de GitHub ------------------------------------------------------------


async def test_rate_limit_waits_until_the_reset_announced_by_github() -> None:
    reset = int(NOW.timestamp()) + 120
    limited = reply(
        403,
        error_body("rate_limit"),
        headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(reset)},
    )
    connector = await _connected(standard_github().on(DEPENDABOT_PATH, limited))
    with pytest.raises(TransientError) as caught:
        await connector.fetch_page(
            since=SINCE, cursor=json.dumps({"feed": "dependabot"}), backfill=True
        )
    assert caught.value.retry_after == 120
    assert caught.value.user_message == RATE_LIMITED


@pytest.mark.parametrize(("status", "retry_after"), [(429, "30"), (403, "45")])
async def test_retry_after_is_respected(status: int, retry_after: str) -> None:
    limited = reply(status, error_body("rate_limit"), headers={"Retry-After": retry_after})
    connector = await _connected(standard_github().on(DEPENDABOT_PATH, limited))
    with pytest.raises(TransientError) as caught:
        await connector.fetch_page(
            since=SINCE, cursor=json.dumps({"feed": "dependabot"}), backfill=True
        )
    assert caught.value.retry_after == float(retry_after)


async def test_429_without_header_still_backs_off() -> None:
    connector = await _connected(standard_github().on(DEPENDABOT_PATH, reply(429)))
    with pytest.raises(TransientError) as caught:
        await connector.fetch_page(
            since=SINCE, cursor=json.dumps({"feed": "dependabot"}), backfill=True
        )
    assert caught.value.retry_after is not None
    assert caught.value.retry_after >= 60


async def test_a_rate_limited_optional_feed_is_retried_not_declared_unavailable() -> None:
    limited = reply(403, error_body("rate_limit"), headers={"Retry-After": "5"})
    fake = standard_github().on(
        SECRET_SCANNING_PATH, limited, reply(200, fixture("secret_scanning_open.json"))
    )
    connector = await _connected(fake)
    records = _records(await walk(connector, since=SINCE, backfill=True))
    assert len(records) == 8
    assert connector.fake_time.sleeps
    assert connector.fake_time.sleeps[0] >= 5
    assert _features(connector)[Feed.SECRET_SCANNING]["available"] is True


@pytest.mark.parametrize("header", ["abc", "-5", "1e9", "99999999999999999999", " 3"])
async def test_hostile_rate_limit_headers_are_bounded(header: str) -> None:
    limited = reply(
        429,
        headers={"Retry-After": header, "X-RateLimit-Reset": header, "X-RateLimit-Remaining": "0"},
    )
    connector = await _connected(standard_github().on(DEPENDABOT_PATH, limited))
    with pytest.raises(TransientError) as caught:
        await connector.fetch_page(
            since=SINCE, cursor=json.dumps({"feed": "dependabot"}), backfill=True
        )
    assert caught.value.retry_after is not None
    assert 1 <= caught.value.retry_after <= 3600


# --- Droits du jeton ----------------------------------------------------------------------


async def test_fine_grained_token_is_accepted_and_the_report_is_honest() -> None:
    connector = await _connected(standard_github())
    report = await connector.validate_permissions()
    assert report.ok is True
    assert report.excessive == ()
    assert report.missing == ()
    assert report.message is not None
    assert "lecture seule" in report.message  # ce qui n'est pas vérifiable est dit


async def test_report_lists_the_features_the_token_or_the_plan_lacks() -> None:
    fake = (
        standard_github()
        .on(SECRET_SCANNING_PATH, reply(404, error_body("not_found")))
        .on(AUDIT_LOG_PATH, reply(403, error_body("plan")))
    )
    connector = await _connected(fake)
    report = await connector.validate_permissions()
    assert report.ok is True  # Dependabot, le socle, fonctionne
    assert report.missing == (
        "Secret scanning alerts : lecture",
        "Administration (organisation) : lecture",
    )


async def test_classic_token_with_write_scopes_is_refused() -> None:
    org = reply(
        200,
        error_body("organization"),
        headers={"X-OAuth-Scopes": "repo, security_events, admin:org, read:audit_log"},
    )
    fake = standard_github().on(ORG_PATH, org)
    connector = await _connected(fake, token=CLASSIC_TOKEN)
    report = await connector.validate_permissions()
    assert report.ok is False
    assert report.excessive == ("admin:org", "repo")
    with pytest.raises(PermanentError) as caught:
        await walk(connector, since=SINCE, backfill=True)
    assert caught.value.user_message.startswith(TOKEN_TOO_BROAD.split("{", 1)[0])
    # Rien n'est lu chez le client avec un jeton trop large.
    assert fake.paths() == [
        ORG_PATH,
        DEPENDABOT_PATH,
        SECRET_SCANNING_PATH,
        AUDIT_LOG_PATH,
        ORG_PATH,
    ]


async def test_classic_token_scopes_from_github_are_never_echoed_raw() -> None:
    scopes = "repo, <script>alert(1)</script>, " + "x" * 500
    org = reply(200, error_body("organization"), headers={"X-OAuth-Scopes": scopes})
    connector = await _connected(standard_github().on(ORG_PATH, org), token=CLASSIC_TOKEN)
    with pytest.raises(PermanentError) as caught:
        await walk(connector, since=SINCE, backfill=True)
    assert "<script>" not in caught.value.user_message
    assert len(caught.value.user_message) < 600


async def test_classic_read_only_token_is_accepted() -> None:
    org = reply(
        200,
        error_body("organization"),
        headers={"X-OAuth-Scopes": "security_events, read:org, read:audit_log"},
    )
    connector = await _connected(standard_github().on(ORG_PATH, org), token=CLASSIC_TOKEN)
    report = await connector.validate_permissions()
    assert (report.ok, report.excessive) == (True, ())


# --- Le jeton ne sort jamais ---------------------------------------------------------------


async def test_the_token_never_appears_in_logs_errors_or_state(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)  # tous les loggers, httpx et httpcore compris
    for name in ("httpx", "httpcore", "clearsoc", "clearsoc.connectors"):
        logging.getLogger(name).setLevel(logging.DEBUG)
    scenarios = [
        standard_github(),
        standard_github().on(ORG_PATH, reply(401, error_body("bad_credentials"))),
        standard_github().on(SECRET_SCANNING_PATH, reply(403, error_body("plan"))),
        standard_github().on(DEPENDABOT_PATH, reply(429, headers={"Retry-After": "1"})),
        standard_github().on(DEPENDABOT_PATH, reply(500)),
        standard_github().on(DEPENDABOT_PATH, httpx.Response(200, content=b"<html>")),
    ]
    messages: list[str] = []
    for fake in scenarios:
        connector = await _connected(fake)
        try:
            await walk(connector, since=SINCE, backfill=True)
        except ConnectorError as exc:
            messages += [exc.user_message, str(exc), repr(exc)]
        messages += [
            repr(connector.context),
            repr(connector),
            json.dumps(connector.updates, default=str),
        ]
        await connector.disconnect()
        assert fake.hosts() == {"api.github.com"}

    assert caplog.records  # la capture a bien vu passer des logs
    everything = caplog.text + "\n".join(messages)
    assert FINE_GRAINED_TOKEN not in everything
    assert FINE_GRAINED_TOKEN[11:] not in everything
    assert FINE_GRAINED_TOKEN[-20:] not in everything


async def test_the_token_is_not_kept_on_the_client_after_disconnect() -> None:
    connector = await _connected(standard_github())
    await connector.disconnect()
    assert connector._client is None
