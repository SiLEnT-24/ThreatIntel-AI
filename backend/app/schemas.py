import re
from typing import Literal
from pydantic import BaseModel, EmailStr, Field, field_validator

Status = Literal["New", "Under Investigation", "Confirmed Threat", "Resolved", "False Positive"]


def normalized_name(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    if len(value) < 2:
        raise ValueError("Name must contain at least 2 non-space characters")
    return value


class RegisterIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)

    @field_validator("name")
    @classmethod
    def name_not_blank(cls, value):
        return normalized_name(value)

    @field_validator("password")
    @classmethod
    def strong(cls, v):
        if not (re.search(r"[A-Za-z]", v) and re.search(r"\d", v)):
            raise ValueError("Password must contain letters and numbers")
        return v


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=128)


class ProfileUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=80)
    current_password: str | None = None
    new_password: str | None = Field(default=None, min_length=8, max_length=128)

    @field_validator("name")
    @classmethod
    def name_not_blank(cls, value):
        return normalized_name(value)

    @field_validator("new_password")
    @classmethod
    def strong_new_password(cls, value):
        if value is not None and not (re.search(r"[A-Za-z]", value) and re.search(r"\d", value)):
            raise ValueError("Password must contain letters and numbers")
        return value


class AnalyzeIn(BaseModel):
    content: str = Field(min_length=1, max_length=2_000_000)


class HeaderIn(BaseModel):
    headers: str = Field(min_length=5, max_length=500_000)


class ValueIn(BaseModel):
    value: str = Field(min_length=1, max_length=2048)


class AIIn(BaseModel):
    investigation_id: str = Field(max_length=40)
    question: str = Field(default="", max_length=1000)


class AIChatIn(BaseModel):
    question: str = Field(min_length=1, max_length=1000)

    @field_validator("question")
    @classmethod
    def question_not_blank(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("Question cannot be blank")
        return value


class StatusIn(BaseModel):
    status: Status


class NoteIn(BaseModel):
    text: str = Field(min_length=1, max_length=2000)

    @field_validator("text")
    @classmethod
    def note_not_blank(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("Note cannot be blank")
        return value


class VerifyIn(BaseModel):
    investigation_id: str = Field(max_length=40)
    sha256: str | None = Field(default=None, max_length=64)

    @field_validator("sha256")
    @classmethod
    def valid_sha256(cls, value):
        if value is None or not value.strip():
            return None
        value = value.strip()
        if not re.fullmatch(r"[a-fA-F0-9]{64}", value):
            raise ValueError("SHA-256 must contain exactly 64 hexadecimal characters")
        return value


class RoleIn(BaseModel):
    role: Literal["admin", "analyst", "user"] | None = None
    is_active: bool | None = None
