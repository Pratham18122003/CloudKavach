"""Read-only AWS STS account validation service.

Security guarantees:
- Calls only read-only STS APIs (`sts:AssumeRole` and `sts:GetCallerIdentity`).
- Never logs, persists, or returns AWS AccessKeyId, SecretAccessKey, or SessionToken.
"""

from __future__ import annotations

from dataclasses import dataclass

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound

_STS_BOTO_CONFIG = BotoConfig(connect_timeout=5, read_timeout=10, retries={"max_attempts": 1})


@dataclass(frozen=True)
class STSValidationResult:
    valid: bool
    aws_account_id: str | None
    identity_arn: str | None
    detail: str


def validate_aws_target(
    *,
    auth_type: str,
    profile_name: str | None = None,
    role_arn: str | None = None,
    external_id: str | None = None,
    region: str = "us-east-1",
) -> STSValidationResult:
    """Validate AWS connectivity using read-only STS GetCallerIdentity."""
    try:
        if auth_type == "profile":
            session = boto3.Session(profile_name=profile_name, region_name=region)
            sts_client = session.client("sts", config=_STS_BOTO_CONFIG)
            identity = sts_client.get_caller_identity()
        elif auth_type == "role_arn":
            if not role_arn:
                return STSValidationResult(
                    valid=False,
                    aws_account_id=None,
                    identity_arn=None,
                    detail="IAM Role ARN is required for role_arn validation.",
                )
            base_session = boto3.Session(region_name=region)
            base_sts = base_session.client("sts", config=_STS_BOTO_CONFIG)
            assume_kwargs: dict[str, str] = {
                "RoleArn": role_arn,
                "RoleSessionName": "CloudGuardValidation",
                "DurationSeconds": 900,
            }
            if external_id:
                assume_kwargs["ExternalId"] = external_id
            assumed = base_sts.assume_role(**assume_kwargs)
            creds = assumed["Credentials"]
            # Use ephemeral assumed credentials strictly in memory for GetCallerIdentity only.
            temp_sts = boto3.client(
                "sts",
                region_name=region,
                aws_access_key_id=creds["AccessKeyId"],
                aws_secret_access_key=creds["SecretAccessKey"],
                aws_session_token=creds["SessionToken"],
                config=_STS_BOTO_CONFIG,
            )
            del creds, assumed
            identity = temp_sts.get_caller_identity()
        else:
            return STSValidationResult(
                valid=False,
                aws_account_id=None,
                identity_arn=None,
                detail=f"Unsupported auth_type: {auth_type}",
            )

        account_id = str(identity.get("Account") or "")
        identity_arn = str(identity.get("Arn") or "")
        return STSValidationResult(
            valid=True,
            aws_account_id=account_id or None,
            identity_arn=identity_arn or None,
            detail="AWS STS identity verified (read-only GetCallerIdentity succeeded).",
        )
    except ProfileNotFound:
        return STSValidationResult(
            valid=False,
            aws_account_id=None,
            identity_arn=None,
            detail="Configured AWS CLI profile was not found.",
        )
    except NoCredentialsError:
        return STSValidationResult(
            valid=False,
            aws_account_id=None,
            identity_arn=None,
            detail="No AWS credentials available to perform STS validation.",
        )
    except ClientError as exc:
        err_code = exc.response.get("Error", {}).get("Code", "ClientError")
        return STSValidationResult(
            valid=False,
            aws_account_id=None,
            identity_arn=None,
            detail=f"AWS STS validation failed ({err_code}).",
        )
    except BotoCoreError as exc:
        return STSValidationResult(
            valid=False,
            aws_account_id=None,
            identity_arn=None,
            detail=f"AWS STS connection error ({exc.__class__.__name__}).",
        )
