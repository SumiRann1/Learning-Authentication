from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.auth.security import email_address, validate_password


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class EmailInput(Input):
    email: str = Field(max_length=254)

    @field_validator("email")
    @classmethod
    def normalize(cls, value):
        return email_address(value)


class LoginInput(EmailInput):
    password: str = Field(min_length=1, max_length=128)


class TokenPassword(Input):
    token: str = Field(min_length=43, max_length=43)
    password: str = Field(max_length=128)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value):
        return validate_password(value)


class ChangePassword(Input):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(max_length=128)

    @field_validator("new_password")
    @classmethod
    def validate_password(cls, value):
        return validate_password(value)
