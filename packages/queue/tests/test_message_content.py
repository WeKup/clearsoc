"""Un message de la file ne porte que des identifiants : jamais de credential ni de secret."""

import uuid

import pytest
import redis.asyncio as aioredis
from pydantic import ValidationError

from clearsoc_queue.notifications import Notification
from clearsoc_queue.streams import StreamMessage, publish
from queue_support import STREAM, new_message

ALLOWED_FIELDS = {"organization_id", "raw_event_id", "alert_id", "schema_version"}


def test_message_schema_is_exactly_the_allowed_identifiers() -> None:
    """Ajouter un champ (payload, credentials…) doit faire échouer ce test, donc être revu."""
    assert set(StreamMessage.model_fields) == ALLOWED_FIELDS
    assert set(Notification.model_fields) == {"type", "entity_id"}


def test_message_carries_organization_and_raw_event_ids() -> None:
    org, raw = uuid.uuid4(), uuid.uuid4()
    fields = StreamMessage(organization_id=org, raw_event_id=raw).to_fields()
    assert fields["organization_id"] == str(org)
    assert fields["raw_event_id"] == str(raw)


def test_organization_and_raw_event_ids_are_mandatory() -> None:
    with pytest.raises(ValidationError):
        StreamMessage.model_validate({"raw_event_id": str(uuid.uuid4())})
    with pytest.raises(ValidationError):
        StreamMessage.model_validate({"organization_id": str(uuid.uuid4())})


@pytest.mark.parametrize(
    "extra",
    [
        {"credentials": {"access_key": "AKIAIOSFODNN7EXAMPLE"}},
        {"secret": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
        {"password": "hunter2"},
        {"token": "ghp_abcdefghijklmnopqrstuvwxyz0123456789"},
        {"payload": {"anything": 1}},
        {"normalized": {"class_uid": 2001}},
        {"authorization": "Bearer abc"},
    ],
)
def test_any_extra_field_is_refused(extra: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        StreamMessage(organization_id=uuid.uuid4(), raw_event_id=uuid.uuid4(), **extra)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        StreamMessage.from_fields(
            {
                "organization_id": str(uuid.uuid4()),
                "raw_event_id": str(uuid.uuid4()),
                **{k: str(v) for k, v in extra.items()},
            }
        )


@pytest.mark.docker
async def test_what_is_stored_in_redis_is_only_identifiers(redis: aioredis.Redis) -> None:
    message = new_message()
    await publish(redis, STREAM, message)
    ((_, stored),) = await redis.xrange(STREAM)

    assert set(stored) <= ALLOWED_FIELDS
    assert stored["organization_id"] == str(message.organization_id)
    assert stored["raw_event_id"] == str(message.raw_event_id)
    for value in stored.values():
        # Chaque valeur est un UUID ou le numéro de schéma : rien d'autre ne peut s'y cacher.
        assert value == "1" or uuid.UUID(value)
