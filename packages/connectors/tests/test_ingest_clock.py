"""Heure d'un événement : jamais dans le futur au-delà d'une tolérance (expéditeur)."""

from datetime import UTC, datetime, timedelta

from clearsoc_connectors.ingest import FUTURE_TOLERANCE, clamp_future
from clearsoc_connectors.webhook import FieldMapping, normalize_webhook

RECEIVED = datetime(2027, 1, 15, 3, 0, tzinfo=UTC)
BASE = normalize_webhook({}, FieldMapping(), RECEIVED)


def event_at(moment: datetime, **extra: datetime):  # type: ignore[no-untyped-def]
    return BASE.model_copy(update={"time": moment, **extra})


def test_the_tolerance_is_a_few_minutes() -> None:
    assert timedelta(minutes=1) <= FUTURE_TOLERANCE <= timedelta(minutes=10)


def test_a_past_event_is_kept_as_is() -> None:
    old = event_at(RECEIVED - timedelta(days=3))
    assert clamp_future(old, RECEIVED) == old


def test_a_slightly_future_event_is_kept_within_the_tolerance() -> None:
    near = event_at(RECEIVED + FUTURE_TOLERANCE)
    assert clamp_future(near, RECEIVED) == near


def test_a_future_event_beyond_the_tolerance_is_set_to_the_reception_time() -> None:
    far = event_at(RECEIVED + FUTURE_TOLERANCE + timedelta(seconds=1))
    assert clamp_future(far, RECEIVED).time == RECEIVED
    year_3000 = event_at(datetime(3000, 1, 1, tzinfo=UTC))
    assert clamp_future(year_3000, RECEIVED).time == RECEIVED


def test_start_and_end_of_an_aggregated_event_are_clamped_too() -> None:
    future = RECEIVED + timedelta(days=2)
    clamped = clamp_future(
        event_at(RECEIVED, start_time=RECEIVED - timedelta(minutes=3), end_time=future), RECEIVED
    )
    assert clamped.start_time == RECEIVED - timedelta(minutes=3)
    assert clamped.end_time == RECEIVED


def test_nothing_else_changes() -> None:
    far = event_at(RECEIVED + timedelta(days=9))
    clamped = clamp_future(far, RECEIVED)
    assert clamped.model_copy(update={"time": far.time}) == far
