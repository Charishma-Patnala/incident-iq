from pydantic import BaseModel, ConfigDict


class RequestSchema(BaseModel):
    """Base schema for untrusted API request data."""

    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )


class ResponseSchema(BaseModel):
    """Base schema for public API response data."""

    model_config = ConfigDict(
        from_attributes=True,
    )
