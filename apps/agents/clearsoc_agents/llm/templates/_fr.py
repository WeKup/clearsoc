"""Français des templates : nombres, pluriels, dates UTC, durées, articles.

Règles suivies (Imprimerie nationale, usage des textes de démo) :
- nombres groupés par trois avec une espace insécable : « 12 000 », décimales à la virgule ;
- pluriel à partir de 2 : « 0 échec », « 1 échec », « 2 échecs » ;
- heures en UTC : « 03:41 UTC », « 1er nov. 03:41:05 UTC ». Le jour suit l'usage français
  (« 1er nov. », « 6 nov. »), et non le « 01 nov. » de `apps/web/src/lib/format.ts` ;
- nombres de un à seize écrits en lettres en début de phrase (« Six minutes plus tard »).
"""

from datetime import date, datetime, timedelta

NBSP = "\u00a0"

_MONTHS = (
    "janv.",
    "févr.",
    "mars",
    "avr.",
    "mai",
    "juin",
    "juil.",
    "août",
    "sept.",
    "oct.",
    "nov.",
    "déc.",
)
_WORDS = (
    "zéro",
    "un",
    "deux",
    "trois",
    "quatre",
    "cinq",
    "six",
    "sept",
    "huit",
    "neuf",
    "dix",
    "onze",
    "douze",
    "treize",
    "quatorze",
    "quinze",
    "seize",
)
_VOWEL_START = tuple("aeiouyhàâéèêëîïôöûüAEIOUYHÀÂÉÈÊËÎÏÔÖÛÜ")


def number(n: int) -> str:
    """« 12 000 », « 412 », « -3 »."""
    sign, digits = ("-", str(-n)) if n < 0 else ("", str(n))
    groups: list[str] = []
    while len(digits) > 3:
        groups.insert(0, digits[-3:])
        digits = digits[:-3]
    groups.insert(0, digits)
    return sign + NBSP.join(groups)


def decimal(value: float, digits: int = 1) -> str:
    """« 8,8 », « 10 » (pas de « ,0 » inutile)."""
    rounded = round(value, digits)
    if rounded == int(rounded):
        return number(int(rounded))
    whole, _, fraction = f"{rounded:.{digits}f}".partition(".")
    return number(int(whole)) + "," + fraction.rstrip("0")


def plural(n: int, singular: str, plural_form: str | None = None) -> str:
    """« 1 échec », « 12 échecs », « 0 échec ». Le nombre est formaté par `number`."""
    word = singular if abs(n) < 2 else (plural_form or singular + "s")
    return f"{number(n)}{NBSP}{word}"


def in_words(n: int) -> str:
    """Le nombre en lettres de zéro à seize, en chiffres au-delà."""
    return _WORDS[n] if 0 <= n < len(_WORDS) else number(n)


def capitalize(text: str) -> str:
    return text[:1].upper() + text[1:]


def time_utc(at: datetime) -> str:
    """« 03:41 UTC »."""
    return f"{at:%H:%M} UTC"


def timestamp_utc(at: datetime) -> str:
    """« 1er nov. 03:41:05 UTC »."""
    return f"{day(at)} {at:%H:%M:%S} UTC"


def day(at: date) -> str:
    """« 1er nov. », « 6 nov. », « 13 sept. »."""
    number = "1er" if at.day == 1 else str(at.day)
    return f"{number} {_MONTHS[at.month - 1]}"


def day_year(at: date) -> str:
    """« 13 sept. 2023 »."""
    return f"{day(at)} {at.year}"


def moment(at: datetime, *, with_day: bool) -> str:
    """« à 03:41 UTC », ou « le 01 nov. à 03:41 UTC » quand la date compte (historique)."""
    return f"le {day(at)} à {time_utc(at)}" if with_day else f"à {time_utc(at)}"


def since(at: datetime, *, with_day: bool) -> str:
    """« depuis 03:41 UTC », « depuis le 01 nov. à 03:41 UTC »."""
    return f"depuis le {day(at)} à {time_utc(at)}" if with_day else f"depuis {time_utc(at)}"


def span(start: datetime, end: datetime, *, with_day: bool) -> str:
    """« de 23:49 à 00:06 UTC » ; avec la date si elle compte ou si l'intervalle dépasse un jour."""
    if with_day or end - start >= timedelta(hours=20):
        return f"du {day(start)} à {start:%H:%M} au {day(end)} à {end:%H:%M} UTC"
    return f"de {start:%H:%M} à {end:%H:%M} UTC"


def displayed_minutes(delta: timedelta) -> float:
    """La durée, en minutes, telle que `duration` l'affiche (arrondie de la même façon).

    Un débit calculé à partir de cette valeur est cohérent avec la durée écrite : « 214 lectures
    en 3 minutes, soit environ 71 par minute », jamais 74 calculé sur 2 min 54 s.
    """
    seconds = max(0, int(delta.total_seconds()))
    if seconds < 60:
        return max(seconds, 1) / 60
    minutes = round(seconds / 60)
    if minutes < 24 * 60:
        return float(minutes)
    return float(round(minutes / 60 / 24) * 24 * 60)


def displayed_span_minutes(start: datetime, end: datetime) -> int:
    """Minutes entre deux heures telles que `span` les affiche (HH:MM, secondes ignorées).

    « de 23:49 à 00:06 UTC » fait 17 minutes, passage de minuit compris : le nombre écrit à côté
    d'un intervalle se vérifie à la lecture de cet intervalle.
    """
    floor = timedelta(seconds=start.second, microseconds=start.microsecond)
    floor_end = timedelta(seconds=end.second, microseconds=end.microsecond)
    return max(0, int(((end - floor_end) - (start - floor)).total_seconds()) // 60)


def duration(delta: timedelta) -> str:
    """« 45 secondes », « 6 minutes », « 1 h 12 min », « 3 jours »."""
    seconds = max(0, int(delta.total_seconds()))
    if seconds < 60:
        return plural(max(seconds, 1), "seconde")
    minutes = round(seconds / 60)
    if minutes < 60:
        return plural(minutes, "minute")
    hours, rest = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}{NBSP}h" + (f" {rest:02d}{NBSP}min" if rest else "")
    return plural(round(minutes / 60 / 24), "jour")


def duration_words(delta: timedelta) -> str:
    """Comme `duration`, en lettres jusqu'à seize : pour un début de phrase (« Six minutes »)."""
    seconds = max(0, int(delta.total_seconds()))
    if seconds < 60:
        n, unit = max(seconds, 1), "seconde"
    elif round(seconds / 60) < 60:
        n, unit = round(seconds / 60), "minute"
    else:
        return duration(delta)
    word = "une" if n == 1 else in_words(n)
    return capitalize(word) + " " + unit + ("s" if n > 1 else "")


def starts_with_vowel(word: str) -> bool:
    return word.startswith(_VOWEL_START)


def of(noun_phrase: str) -> str:
    """« de » contracté devant un groupe nominal à article : « du dépôt », « de la clé »,
    « de l'utilisateur », « des comptes ». Sans article : « de X » (jamais d'élision devant une
    valeur lue dans un log, qui peut commencer par n'importe quoi)."""
    if noun_phrase.startswith("le "):
        return "du " + noun_phrase[3:]
    if noun_phrase.startswith("les "):
        return "des " + noun_phrase[4:]
    return "de " + noun_phrase


def to(noun_phrase: str) -> str:
    """« à » contracté : « au dépôt », « à la clé », « à l'utilisateur », « aux comptes »."""
    if noun_phrase.startswith("le "):
        return "au " + noun_phrase[3:]
    if noun_phrase.startswith("les "):
        return "aux " + noun_phrase[4:]
    return "à " + noun_phrase


def agree(feminine: bool, masculine_form: str, feminine_form: str) -> str:
    return feminine_form if feminine else masculine_form


def indefinite(label: str, feminine: bool) -> str:
    """« une clé d'accès », « un jeton »."""
    return ("une " if feminine else "un ") + label


def definite(label: str, feminine: bool) -> str:
    """« la clé d'accès », « le jeton », « l'identifiant »."""
    if starts_with_vowel(label):
        return "l'" + label
    return ("la " if feminine else "le ") + label


def join_and(items: list[str]) -> str:
    """« a », « a et b », « a, b et c »."""
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " et " + items[-1]
