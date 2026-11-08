"""Français des templates : nombres, pluriels, dates au format du front, durées, contractions."""

from datetime import UTC, date, datetime, timedelta

import pytest

from clearsoc_agents.llm.templates import _fr as fr

NBSP = "\u00a0"
AT = datetime(2026, 11, 1, 3, 41, 5, tzinfo=UTC)


@pytest.mark.parametrize(
    ("n", "expected"),
    [(0, "0"), (7, "7"), (412, "412"), (1_342, "1 342"), (12_000, "12 000"), (-3_500, "-3 500")],
)
def test_numbers_are_grouped_with_a_no_break_space(n: int, expected: str) -> None:
    assert fr.number(n) == expected.replace(" ", NBSP)


@pytest.mark.parametrize(("value", "expected"), [(8.8, "8,8"), (10.0, "10"), (9.15, "9,2")])
def test_decimals_use_a_comma(value: float, expected: str) -> None:
    assert fr.decimal(value) == expected


@pytest.mark.parametrize(
    ("n", "expected"),
    [(0, "0 échec"), (1, "1 échec"), (2, "2 échecs"), (412, "412 échecs"), (1_000, "1 000 échecs")],
)
def test_plurals_for_zero_one_and_many(n: int, expected: str) -> None:
    assert fr.plural(n, "échec") == expected.replace(" ", NBSP)


def test_irregular_plural() -> None:
    assert fr.plural(3, "journal", "journaux") == f"3{NBSP}journaux"


def test_dates_follow_french_usage() -> None:
    """« 1er nov. », « 6 nov. » : pas le « 01 nov. » de `formatTimestampUtc` du front."""
    assert fr.timestamp_utc(AT) == "1er nov. 03:41:05 UTC"
    assert fr.time_utc(AT) == "03:41 UTC"
    assert fr.day(date(2026, 11, 6)) == "6 nov."
    assert fr.day(date(2026, 11, 21)) == "21 nov."
    assert fr.day_year(date(2023, 9, 13)) == "13 sept. 2023"


def test_moments_with_and_without_the_day() -> None:
    assert fr.moment(AT, with_day=False) == "à 03:41 UTC"
    assert fr.moment(AT, with_day=True) == "le 1er nov. à 03:41 UTC"
    assert fr.since(AT, with_day=False) == "depuis 03:41 UTC"
    end = AT + timedelta(minutes=17)
    assert fr.span(AT, end, with_day=False) == "de 03:41 à 03:58 UTC"
    assert fr.span(AT, AT + timedelta(days=2), with_day=False).startswith("du 1er nov. à 03:41")


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [
        (0, "1 seconde"),
        (45, "45 secondes"),
        (60, "1 minute"),
        (174, "3 minutes"),
        (4_320, "1 h 12 min"),
        (7_200, "2 h"),
        (3 * 86_400, "3 jours"),
    ],
)
def test_durations(seconds: int, expected: str) -> None:
    # Espaces insécables entre le nombre et son unité : comparées ici comme des espaces.
    assert fr.duration(timedelta(seconds=seconds)).replace(NBSP, " ") == expected


def test_durations_in_words_at_the_start_of_a_sentence() -> None:
    assert fr.duration_words(timedelta(minutes=6)) == "Six minutes"
    assert fr.duration_words(timedelta(minutes=1)) == "Une minute"
    assert fr.duration_words(timedelta(minutes=45)) == "45 minutes"


@pytest.mark.parametrize(
    ("phrase", "of", "to"),
    [
        ("le dépôt acme", "du dépôt acme", "au dépôt acme"),
        ("la clé", "de la clé", "à la clé"),
        ("l'instance web-1", "de l'instance web-1", "à l'instance web-1"),
        ("les comptes", "des comptes", "aux comptes"),
    ],
)
def test_contractions(phrase: str, of: str, to: str) -> None:
    assert fr.of(phrase) == of
    assert fr.to(phrase) == to


def test_articles_and_agreement() -> None:
    assert fr.indefinite("clé d'accès", feminine=True) == "une clé d'accès"
    assert fr.definite("jeton npm", feminine=False) == "le jeton npm"
    assert fr.definite("identifiant", feminine=False) == "l'identifiant"
    assert fr.agree(True, "détecté", "détectée") == "détectée"
    assert fr.join_and(["a", "b", "c"]) == "a, b et c"


@pytest.mark.parametrize("seconds", [60, 174, 179, 181, 1_799, 4_320, 7_200, 86_400 * 3])
def test_displayed_minutes_match_the_displayed_duration(seconds: int) -> None:
    """Un débit calculé sur `displayed_minutes` est cohérent avec la durée écrite."""
    delta = timedelta(seconds=seconds)
    text = fr.duration(delta).replace(NBSP, " ")
    minutes = fr.displayed_minutes(delta)
    if text.endswith("jours"):
        assert minutes == int(text.split()[0]) * 1440
    elif "h" in text:
        hours, _, rest = text.partition(" h")
        assert minutes == int(hours) * 60 + (int(rest.split()[0]) if rest.strip() else 0)
    else:
        assert minutes == int(text.split()[0])


def test_span_minutes_read_on_the_displayed_times_across_midnight() -> None:
    start = datetime(2026, 10, 31, 23, 49, 59, tzinfo=UTC)
    end = datetime(2026, 11, 1, 0, 6, 0, tzinfo=UTC)
    assert fr.span(start, end, with_day=False) == "de 23:49 à 00:06 UTC"
    assert fr.displayed_span_minutes(start, end) == 17  # et non 16 min 01 s arrondi à 16
