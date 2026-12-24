"""Pydantic schemas and strict input validation for AWS account targets."""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
ROLE_ARN_RE = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@/-]{1,128}$")
EXTERNAL_ID_RE = re.compile(r"^[A-Za-z0-9+=,.@:/_][A-Za-z0-9+=,.@:/_-]{1,127}$")
AWS_REGION_RE = re.compile(r"^[a-z]{2}(-[a-z0-9]+)+-\d+$")


def validate_profile_name_value(value: str) -> str:
    cleaned = value.strip()
    if not PROFILE_NAME_RE.match(cleaned):
        raise ValueError(
            "Invalid AWS profile name. Must start with an alphanumeric character and use only letters, digits, '_', '.', or '-'."
        )
    return cleaned


def validate_role_arn_value(value: str) -> str:
    cleaned = value.strip()
    if not ROLE_ARN_RE.match(cleaned):
        raise ValueError("Invalid IAM Role ARN format (expected arn:aws:iam::<12-digit-id>:role/<name>).")
    return cleaned


def validate_external_id_value(value: str) -> str:
    cleaned = value.strip()
    if not EXTERNAL_ID_RE.match(cleaned):
        raise ValueError(
            "Invalid External ID. Must be 2-128 safe characters and must not start with '-'."
        )
    return cleaned


def validate_region_value(value: str) -> str:
    cleaned = value.strip()
    if not AWS_REGION_RE.match(cleaned):
        raise ValueError(f"Invalid AWS region format: {cleaned!r}")
    return cleaned


class _AWSAuthMixin(BaseModel):
    auth_type: Literal["profile", "role_arn"]
    profile_name: str | None = None
    role_arn: str | None = None
    external_id: str | None = None
    default_region: str = Field(default="us-east-1")

    @model_validator(mode="after")
    def validate_auth_fields(self) -> _AWSAuthMixin:
        self.default_region = validate_region_value(self.default_region)

        if self.auth_type == "profile":
            if not self.profile_name or not self.profile_name.strip():
                raise ValueError("profile_name is required when auth_type is 'profile'.")
            self.profile_name = validate_profile_name_value(self.profile_name)
            if self.role_arn or self.external_id:
                raise ValueError("role_arn and external_id must be omitted when auth_type is 'profile'.")
        else:
            if not self.role_arn or not self.role_arn.strip():
                raise ValueError("role_arn is required when auth_type is 'role_arn'.")
            self.role_arn = validate_role_arn_value(self.role_arn)
            if self.external_id is not None and self.external_id.strip():
                self.external_id = validate_external_id_value(self.external_id)
            else:
                self.external_id = None
            if self.profile_name:
                raise ValueError("profile_name must be omitted when auth_type is 'role_arn'.")
        return self


class AWSAccountCreateRequest(_AWSAuthMixin):
    """Payload to register an AWS account target for scanning."""

    label: str = Field(min_length=2, max_length=120)

    @model_validator(mode="after")
    def clean_label(self) -> AWSAccountCreateRequest:
        self.label = self.label.strip()
        if len(self.label) < 2:
            raise ValueError("Account label must contain at least 2 non-whitespace characters.")
        return self


class AWSAccountValidateRequest(BaseModel):
    """Validate either an existing saved account_id or inline read-only AWS config."""

    account_id: uuid.UUID | None = None
    auth_type: Literal["profile", "role_arn"] | None = None
    profile_name: str | None = None
    role_arn: str | None = None
    external_id: str | None = None
    default_region: str = "us-east-1"

    @model_validator(mode="after")
    def validate_mode(self) -> AWSAccountValidateRequest:
        if self.account_id is not None:
            return self
        if self.auth_type is None:
            raise ValueError("Either account_id or auth_type must be provided.")
        _AWSAuthMixin(
            auth_type=self.auth_type,
            profile_name=self.profile_name,
            role_arn=self.role_arn,
            external_id=self.external_id,
            default_region=self.default_region,
        )
        self.default_region = validate_region_value(self.default_region)
        if self.profile_name:
            self.profile_name = validate_profile_name_value(self.profile_name)
        if self.role_arn:
            self.role_arn = validate_role_arn_value(self.role_arn)
        if self.external_id:
            self.external_id = validate_external_id_value(self.external_id)
        return self


class AWSAccountResponse(BaseModel):
    """Public AWS account record (never exposes credential material)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    label: str
    auth_type: str
    profile_name: str | None
    role_arn: str | None
    external_id: str | None
    aws_account_id: str | None
    default_region: str
    last_validated_at: datetime | None
    created_at: datetime


class AWSAccountValidateResponse(BaseModel):
    """Read-only STS validation result."""

    valid: bool
    aws_account_id: str | None = None
    identity_arn: str | None = None
    detail: str
    validated_at: datetime | None = None
