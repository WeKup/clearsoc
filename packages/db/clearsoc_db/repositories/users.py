"""Utilisateurs."""

import uuid
from dataclasses import dataclass

from sqlalchemy import column, func, select
from sqlalchemy.ext.asyncio import AsyncSession


@dataclass(frozen=True)
class LoginCandidate:
    user_id: uuid.UUID
    hashed_password: str


async def find_user_for_login(session: AsyncSession, email: str) -> LoginCandidate | None:
    """L'utilisateur qui porte cet e-mail (insensible à la casse), pour la connexion.

    Passe par la fonction SECURITY DEFINER `auth_find_user` : c'est la seule lecture de
    `users` possible sans organisation ni utilisateur courant, et elle ne renvoie que
    l'identifiant et le hachage du mot de passe.
    """
    found = func.auth_find_user(email).table_valued(column("user_id"), column("hashed_password"))
    row = (await session.execute(select(found))).first()
    if row is None:
        return None
    return LoginCandidate(user_id=row.user_id, hashed_password=row.hashed_password)
