"""Repérage et masquage des secrets dans un texte.

Un secret n'est jamais affiché en entier : au plus ses 4 premiers et ses 4 derniers
caractères (`mask_secret`). Les motifs ci-dessous reconnaissent les formats publiés par les
émetteurs (préfixes documentés). Ils servent :

- aux templates d'incident, qui masquent toute valeur lue dans un log avant de l'écrire ;
- au masquage avant envoi à un LLM (phase 3.8) ;
- aux tests de propriétés (« aucun secret en clair »).

Ce module nomme des fournisseurs : il vit dans `clearsoc_shared`, comme `regions.py`, et non
dans les agents (règle d'or).
"""

import re
from dataclasses import dataclass

MASK = "••••"


@dataclass(frozen=True)
class SecretPattern:
    name: str
    regex: re.Pattern[str]


# Formats documentés par les émetteurs. Bornés (`{n,m}`) : aucun retour arrière coûteux.
SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b")),
    SecretPattern("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b")),
    SecretPattern("github-fine-grained", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b")),
    SecretPattern("npm-token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    SecretPattern("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,200}\b")),
    SecretPattern("stripe-live-key", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{16,200}\b")),
    SecretPattern("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    SecretPattern("clearsoc-webhook", re.compile(r"\bwhsec_[A-Za-z0-9_-]{20,200}\b")),
    SecretPattern(
        "jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,500}\.[A-Za-z0-9_-]{8,500}\.[A-Za-z0-9_-]{8,500}")
    ),
    SecretPattern("private-key", re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----")),
)

# `password=…`, `token: …` : la valeur est masquée, le nom du champ reste lisible.
_ASSIGNMENT = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)(\s{0,3}[:=]\s{0,3})"
    r"([^\s,;]{8,200})"
)


def mask_secret(value: str) -> str:
    """Au plus 4 premiers et 4 derniers caractères. Un secret court en montre moins.

    16 caractères ou plus : `AKIA••••MPLE`. De 8 à 15 : les 4 premiers seulement. Moins de 8 :
    rien. Le masque a toujours la même longueur : il ne révèle pas celle du secret.
    """
    if len(value) >= 16:
        return value[:4] + MASK + value[-4:]
    if len(value) >= 8:
        return value[:4] + MASK
    return MASK


def find_secrets(text: str) -> list[str]:
    """Les secrets en clair repérés dans `text` (formats connus et affectations)."""
    found = [m.group(0) for p in SECRET_PATTERNS for m in p.regex.finditer(text)]
    found += [m.group(3) for m in _ASSIGNMENT.finditer(text) if MASK not in m.group(3)]
    return found


def scrub_secrets(text: str) -> str:
    """`text` où chaque secret repéré est remplacé par sa forme masquée."""
    for pattern in SECRET_PATTERNS:
        text = pattern.regex.sub(lambda m: mask_secret(m.group(0)), text)
    return _ASSIGNMENT.sub(
        lambda m: m.group(1) + m.group(2) + (m.group(3) if MASK in m.group(3) else MASK), text
    )


def is_masked(value: str) -> bool:
    return MASK in value
