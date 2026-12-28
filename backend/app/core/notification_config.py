"""Operator-owned notification destinations, never accepted from API users."""

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from uuid import UUID


@dataclass(frozen=True, repr=False)
class Route:
    slack: str | None = None
    email: str | None = None


EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}")
SLACK = re.compile(
    r"https://hooks\.slack\.com/services/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+"
)


def valid_email(value: str) -> bool:
    return len(value) <= 254 and EMAIL.fullmatch(value) is not None


@lru_cache(maxsize=4)
def parse_routes(raw: str) -> dict[UUID, Route]:
    try:
        data = json.loads(raw or "{}")
        if not isinstance(data, dict) or len(data) > 1000:
            raise ValueError
        result = {}
        for key, item in data.items():
            organization = UUID(key)
            if organization in result or not isinstance(item, dict):
                raise ValueError
            if not item or set(item) - {"slack", "email"}:
                raise ValueError
            slack, email = item.get("slack"), item.get("email")
            if "slack" in item and (
                not isinstance(slack, str)
                or len(slack) > 512
                or not SLACK.fullmatch(slack)
            ):
                raise ValueError
            if "email" in item and (
                not isinstance(email, str) or not valid_email(email)
            ):
                raise ValueError
            result[organization] = Route(slack, email)
        return result
    except (TypeError, ValueError, AttributeError):
        raise ValueError("Invalid notification route configuration") from None
