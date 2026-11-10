"""CSRF : double soumission SIGNÉE et liée à la session, plus contrôle d'Origin.

- Le jeton vaut `HMAC(clé CSRF, identifiant de session)`. Il est posé dans un cookie lisible
  par le front (`__Host-`, donc ni sous-domaine ni chemin : impossible à injecter depuis un
  autre site) et renvoyé par le front dans l'en-tête `X-CSRF-Token`.
- Une requête qui modifie quelque chose est acceptée seulement si l'en-tête, le cookie ET le
  jeton attendu pour SA session sont identiques. Le jeton d'une autre session, un jeton
  inventé ou un cookie seul sont refusés.
- Inscription et connexion n'ont pas encore de session : elles sont protégées par le
  contrôle d'Origin (obligatoire), le `Content-Type: application/json` (qu'un formulaire
  d'un autre site ne peut pas envoyer sans pré-vol CORS) et `SameSite`.
"""

import hmac
import uuid

from starlette.requests import Request

from .tokens import derive_key, keyed_digest

HEADER = "x-csrf-token"


class CsrfTokens:
    def __init__(self, secret: str) -> None:
        self._key = derive_key(secret, "csrf")

    def for_session(self, session_id: uuid.UUID) -> str:
        return keyed_digest(self._key, str(session_id))

    def check(self, request: Request, cookie_name: str, session_id: uuid.UUID) -> bool:
        header = request.headers.get(HEADER, "")
        cookie = request.cookies.get(cookie_name, "")
        expected = self.for_session(session_id)
        # Comparaisons en temps constant ; les trois doivent être égaux.
        return (
            bool(header)
            and hmac.compare_digest(header, cookie)
            and hmac.compare_digest(header, expected)
        )
