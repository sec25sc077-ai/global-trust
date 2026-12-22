from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.config import settings
from app.database.db import get_db
from app.models import OneTimeCode, User
from app.security.otp import generate_code, hash_code, verify_code
from app.services.emailer import send_code

router = APIRouter(prefix="/api/otp", tags=["otp"])

# Per-account in-memory throttle for the simple request path.
_requested: dict[str, float] = {}


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


@router.post("/request", response_model=dict)
def request_otp(payload: dict, db: Session = Depends(get_db), request: Request = None):
    email = (payload.get("email") or "").strip().lower()
    if not email or "@" not in email:
        raise HTTPException(status_code=422, detail="Enter a valid email address")

    ip = (request.client.host if request is not None else "unknown")[:64]

    now = time.time()
    last = _requested.get(email, 0.0)
    if now - last < settings.otp_resend_seconds:
        wait = int(settings.otp_resend_seconds - (now - last))
        raise HTTPException(
            status_code=429,
            detail=f"Please wait {wait} seconds before requesting another code.",
            headers={"Retry-After": str(wait)},
        )
    _requested[email] = now

    user = db.query(User).filter(User.email == email).first()
    if user is None:
        raise HTTPException(status_code=404, detail="No account found for that email")

    code = generate_code()
    for stale in (
        db.query(OneTimeCode)
        .filter(
            OneTimeCode.user_id == user.id,
            OneTimeCode.consumed_at.is_(None),
        )
        .all()
    ):
        stale.consumed_at = _now()
    db.add(
        OneTimeCode(
            user_id=user.id,
            purpose="simple_otp",
            code_hash=hash_code(code),
            expires_at=_now() + timedelta(minutes=settings.otp_ttl_minutes),
        )
    )
    db.commit()

    delivery = send_code(user.email, code, "simple_otp")
    reveal_code = settings.simple_otp_code_exposed
    dev_code = code if reveal_code else None
    return {
        "message": "If that account exists, a code has been sent.",
        "delivery": delivery,
        "dev_code": dev_code,
        "expires_in": int(settings.otp_ttl_minutes * 60),
        "request_ip": ip,
    }


@router.post("/verify", response_model=dict)
def verify_code_endpoint(payload: dict, db: Session = Depends(get_db)):
    email = (payload.get("email") or "").strip().lower()
    code = (payload.get("code") or "").strip()
    if not email or "@" not in email:
        raise HTTPException(status_code=422, detail="Enter a valid email address")
    if not code:
        raise HTTPException(status_code=400, detail="Enter the code")

    user = db.query(User).filter(User.email == email).first()
    if user is None:
        raise HTTPException(status_code=400, detail="Incorrect code")

    record = (
        db.query(OneTimeCode)
        .filter(
            OneTimeCode.user_id == user.id,
            OneTimeCode.purpose == "simple_otp",
            OneTimeCode.consumed_at.is_(None),
        )
        .order_by(OneTimeCode.created_at.desc())
        .first()
    )
    if record is None or record.expires_at < _now():
        raise HTTPException(status_code=400, detail="Code expired. Request a new one.")

    record.attempts += 1
    if record.attempts > settings.otp_max_attempts:
        record.consumed_at = _now()
        db.commit()
        raise HTTPException(status_code=429, detail="Too many attempts. Request a new code.")

    if not verify_code(code, record.code_hash):
        db.commit()
        remaining = max(settings.otp_max_attempts - record.attempts, 0)
        raise HTTPException(
            status_code=400,
            detail="Incorrect code" + (f". {remaining} attempt{'s' if remaining != 1 else ''} remaining." if remaining else "."),
        )

    record.consumed_at = _now()
    db.commit()
    return {
        "message": "Code accepted.",
        "verified": True,
    }


__all__ = ["router"]
