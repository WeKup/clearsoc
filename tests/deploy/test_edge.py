"""Point d'entrée (apps/edge/nginx.conf) : le webhook va à l'API, le reste au front.

Adresse du client : le point d'entrée REMPLACE `X-Forwarded-For` par l'adresse de son pair
(`$remote_addr`), il ne le complète jamais. Ce qu'un client écrit dans cet en-tête est donc
perdu dès l'entrée, sur les deux chemins :

    client → edge → api                 X-Forwarded-For: <client>
    client → edge → web (Next) → api    X-Forwarded-For: <client> (recopié tel quel par Next)

d'où `TRUSTED_PROXY_HOPS=1` pour l'API. Le comportement réel (faux en-tête ignoré, même IP
sur les deux chemins) est vérifié sous Docker dans `test_stack.py`.
"""

import re

from deploy_support import ROOT

CONF = (ROOT / "apps/edge/nginx.conf").read_text(encoding="utf-8")


def _strip_comments(text: str) -> str:
    return re.sub(r"#[^\n]*", "", text)


def _blocks(text: str, keyword: str) -> list[tuple[str, str]]:
    """(argument, corps) de chaque bloc `keyword … { … }`, accolades imbriquées comprises."""
    text = _strip_comments(text)
    result = []
    for match in re.finditer(rf"(?<![\w$]){keyword}\s+([^{{;]*)\{{", text):
        depth, start = 1, match.end()
        i = start
        while depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        result.append((match.group(1).strip(), text[start : i - 1]))
    return result


LOCATIONS = _blocks(CONF, "location")


def _proxied() -> list[tuple[str, str]]:
    return [(arg, body) for arg, body in LOCATIONS if "proxy_pass" in body]


def test_every_proxied_location_overwrites_x_forwarded_for() -> None:
    proxied = _proxied()
    assert len(proxied) >= 2
    for arg, body in proxied:
        assert re.search(r"proxy_set_header\s+X-Forwarded-For\s+\$remote_addr\s*;", body), arg


def test_the_client_value_is_never_appended() -> None:
    assert "$proxy_add_x_forwarded_for" not in CONF
    assert "$http_x_forwarded_for" not in CONF
    assert "real_ip_header" not in CONF
    assert "set_real_ip_from" not in CONF


def test_the_webhook_goes_straight_to_the_api() -> None:
    webhook = [(arg, body) for arg, body in _proxied() if "ingest" in arg]
    assert len(webhook) == 1
    arg, body = webhook[0]
    # Identifiant de source seul, chemin canonique renvoyé à l'API (jamais l'URI brute).
    assert arg.startswith("~ ^/api/v1/ingest/webhook/")
    assert re.search(r"proxy_pass\s+http://api/api/v1/ingest/webhook/\$1\s*;", body)
    assert re.search(r"limit_except\s+POST", body)


def test_any_other_ingest_path_is_refused() -> None:
    # Regex insensible à la casse, APRÈS celle du webhook (nginx essaie les regex dans l'ordre ;
    # un préfixe `^~` court-circuiterait la regex du webhook).
    args = [arg for arg, _ in LOCATIONS]
    refused = args.index("~* ^/api/v1/ingest")
    webhook = next(i for i, arg in enumerate(args) if arg.startswith("~ ^/api/v1/ingest/webhook/"))
    assert webhook < refused
    body = LOCATIONS[refused][1]
    assert "return 404" in body
    assert "proxy_pass" not in body


def test_everything_else_goes_to_the_front() -> None:
    others = [(arg, body) for arg, body in _proxied() if "ingest" not in arg]
    assert [arg for arg, _ in others] == ["/"]
    assert re.search(r"proxy_pass\s+http://web\s*;", others[0][1])
    # Aucune autre route de l'API n'est servie directement par le point d'entrée.
    assert CONF.count("proxy_pass http://api") == 1


def test_streams_are_not_buffered() -> None:
    body = dict(_proxied())["/"]
    assert re.search(r"proxy_buffering\s+off\s*;", body)
    assert re.search(r"proxy_read_timeout\s+\d+s\s*;", body)


def test_hardening() -> None:
    assert re.search(r"server_tokens\s+off\s*;", CONF)
    assert re.search(r"client_max_body_size\s+\d+[km]\s*;", CONF)
    # Contrôle de santé sur une adresse locale au conteneur, jamais publiée.
    assert re.search(r"listen\s+127\.0\.0\.1:8081\s*;", CONF)
