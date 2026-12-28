from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe

import jwt
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from pydantic import BaseModel, EmailStr, ValidationError


class EmailCheck(BaseModel):
    email: EmailStr


def check_password_hashing() -> None:
    password_hash = PasswordHash((Argon2Hasher(),))

    password = "DemoPassword123!"

    hashed_password = password_hash.hash(password)
    second_hash = password_hash.hash(password)

    assert hashed_password != password
    assert hashed_password.startswith("$argon2id$")
    assert hashed_password != second_hash

    assert password_hash.verify(
        password,
        hashed_password,
    )

    assert not password_hash.verify(
        "IncorrectPassword",
        hashed_password,
    )

    print("[PASS] Argon2id password hashing")
    print("[PASS] Correct password verification")
    print("[PASS] Incorrect password rejection")
    print("[PASS] Random password salts")


def check_jwt() -> None:
    secret_key = token_urlsafe(32)

    now = datetime.now(UTC)

    payload = {
        "sub": "demo-user-id",
        "iss": "incidentiq",
        "aud": "incidentiq-api",
        "type": "access",
        "iat": now,
        "exp": now + timedelta(minutes=15),
    }

    token = jwt.encode(
        payload,
        secret_key,
        algorithm="HS256",
    )

    decoded = jwt.decode(
        token,
        secret_key,
        algorithms=["HS256"],
        issuer="incidentiq",
        audience="incidentiq-api",
        options={
            "require": [
                "sub",
                "iss",
                "aud",
                "iat",
                "exp",
                "type",
            ]
        },
    )

    assert decoded["sub"] == "demo-user-id"
    assert decoded["type"] == "access"

    print("[PASS] JWT generation")
    print("[PASS] JWT validation")

    expired_payload = {
        **payload,
        "iat": now - timedelta(minutes=20),
        "exp": now - timedelta(minutes=1),
    }

    expired_token = jwt.encode(
        expired_payload,
        secret_key,
        algorithm="HS256",
    )

    try:
        jwt.decode(
            expired_token,
            secret_key,
            algorithms=["HS256"],
            issuer="incidentiq",
            audience="incidentiq-api",
        )
    except jwt.ExpiredSignatureError:
        print("[PASS] Expired JWT rejection")
    else:
        raise AssertionError("Expired token was incorrectly accepted")


def check_email_validation() -> None:
    valid_email = EmailCheck(email="developer@example.com")

    assert valid_email.email == "developer@example.com"

    print("[PASS] Valid email accepted")

    try:
        EmailCheck(email="invalid-email")
    except ValidationError:
        print("[PASS] Invalid email rejected")
    else:
        raise AssertionError("Invalid email was incorrectly accepted")


def main() -> None:
    print("=" * 50)
    print("IncidentIQ Authentication Dependency Check")
    print("=" * 50)

    check_password_hashing()
    check_jwt()
    check_email_validation()

    print("=" * 50)
    print("All authentication dependency checks passed.")
    print("=" * 50)


if __name__ == "__main__":
    main()
