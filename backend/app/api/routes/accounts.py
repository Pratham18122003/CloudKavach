"""AWS account setup and validation routes (/api/accounts, /api/accounts/validate)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.aws_account import AWSAccount
from app.models.scan import Scan
from app.models.user import User
from app.schemas.account import (
    AWSAccountCreateRequest,
    AWSAccountResponse,
    AWSAccountValidateRequest,
    AWSAccountValidateResponse,
)
from app.services.aws_validator import validate_aws_target

router = APIRouter(prefix="/accounts", tags=["accounts"])


def _get_owned_account(db: Session, user_id: uuid.UUID, account_id: uuid.UUID) -> AWSAccount:
    account = db.scalar(
        select(AWSAccount).where(AWSAccount.id == account_id, AWSAccount.user_id == user_id)
    )
    if account is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="AWS account not found.",
        )
    return account


@router.get("", response_model=list[AWSAccountResponse])
def list_accounts(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[AWSAccountResponse]:
    """List AWS accounts owned by the authenticated user."""
    accounts = db.scalars(
        select(AWSAccount)
        .where(AWSAccount.user_id == current_user.id)
        .order_by(AWSAccount.created_at.desc())
    ).all()
    return [AWSAccountResponse.model_validate(acc) for acc in accounts]


@router.get("/{account_id}", response_model=AWSAccountResponse)
def get_account(
    account_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AWSAccountResponse:
    """Fetch a single AWS account owned by the authenticated user."""
    account = _get_owned_account(db, current_user.id, account_id)
    return AWSAccountResponse.model_validate(account)


@router.post("", response_model=AWSAccountResponse, status_code=status.HTTP_201_CREATED)
def create_account(
    payload: AWSAccountCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AWSAccountResponse:
    """Register a read-only AWS account target (CLI profile or IAM Role ARN + External ID)."""
    account = AWSAccount(
        user_id=current_user.id,
        label=payload.label,
        auth_type=payload.auth_type,
        profile_name=payload.profile_name,
        role_arn=payload.role_arn,
        external_id=payload.external_id,
        default_region=payload.default_region,
    )
    db.add(account)
    db.commit()
    db.refresh(account)
    return AWSAccountResponse.model_validate(account)


@router.post("/validate", response_model=AWSAccountValidateResponse)
def validate_account(
    payload: AWSAccountValidateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AWSAccountValidateResponse:
    """Validate AWS connectivity via read-only STS GetCallerIdentity."""
    account: AWSAccount | None = None
    if payload.account_id is not None:
        account = _get_owned_account(db, current_user.id, payload.account_id)
        auth_type = account.auth_type
        profile_name = account.profile_name
        role_arn = account.role_arn
        external_id = account.external_id
        region = account.default_region
    else:
        auth_type = str(payload.auth_type)
        profile_name = payload.profile_name
        role_arn = payload.role_arn
        external_id = payload.external_id
        region = payload.default_region

    result = validate_aws_target(
        auth_type=auth_type,
        profile_name=profile_name,
        role_arn=role_arn,
        external_id=external_id,
        region=region,
    )

    validated_at: datetime | None = None
    if result.valid and account is not None:
        validated_at = datetime.now(timezone.utc)
        if result.aws_account_id and len(result.aws_account_id) == 12 and result.aws_account_id.isdigit():
            account.aws_account_id = result.aws_account_id
        account.last_validated_at = validated_at
        db.commit()

    return AWSAccountValidateResponse(
        valid=result.valid,
        aws_account_id=result.aws_account_id,
        identity_arn=result.identity_arn,
        detail=result.detail,
        validated_at=validated_at,
    )


@router.delete("/{account_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_account(
    account_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    """Delete an owned AWS account configuration if no active scan is running."""
    account = _get_owned_account(db, current_user.id, account_id)
    active_scan = db.scalar(
        select(Scan.id).where(
            Scan.aws_account_id == account.id,
            Scan.status.in_(["queued", "running"]),
        )
    )
    if active_scan is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot delete AWS account while a scan is queued or running.",
        )

    db.delete(account)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
