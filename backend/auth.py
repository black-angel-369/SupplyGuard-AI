"""Supabase-backed authentication and subscription checks for the API."""

import os
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
from fastapi import HTTPException, Request


HTTP_TIMEOUT_SECONDS = 5
ACTIVE_PLANS = {"free", "pro", "enterprise"}


def auth_is_required():
    configured = any(
        os.environ.get(name, "").strip()
        for name in (
            "SUPPLYGUARD_SUPABASE_URL",
            "SUPPLYGUARD_SUPABASE_ANON_KEY",
        )
    )
    value = os.environ.get("SUPPLYGUARD_AUTH_REQUIRED")

    if value is None or not value.strip():
        return configured

    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise HTTPException(
        status_code=503,
        detail="Authentication configuration is invalid.",
    )


def _supabase_settings():
    base_url = os.environ.get("SUPPLYGUARD_SUPABASE_URL", "").strip().rstrip("/")
    anon_key = os.environ.get("SUPPLYGUARD_SUPABASE_ANON_KEY", "").strip()

    if not base_url or not anon_key:
        raise HTTPException(
            status_code=503,
            detail="Authentication is not configured on the server.",
        )

    parsed = urlparse(base_url)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc:
        raise HTTPException(
            status_code=503,
            detail="Authentication is not configured on the server.",
        )
    if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise HTTPException(
            status_code=503,
            detail="Authentication is not configured on the server.",
        )

    return base_url, anon_key


def require_active_subscription(request: Request):
    """Validate the Supabase session and its current profile on protected APIs."""

    request.state.supplyguard_user_id = None
    if not auth_is_required():
        return

    base_url, anon_key = _supabase_settings()
    authorization = request.headers.get("authorization", "")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(status_code=401, detail="Sign in to use SupplyGuard.")

    headers = {
        "apikey": anon_key,
        "Authorization": f"Bearer {token.strip()}",
    }

    try:
        user_response = requests.get(
            f"{base_url}/auth/v1/user",
            headers=headers,
            timeout=HTTP_TIMEOUT_SECONDS,
        )
    except requests.RequestException:
        raise HTTPException(
            status_code=503,
            detail="Authentication service is temporarily unavailable.",
        ) from None

    if user_response.status_code in {401, 403}:
        raise HTTPException(status_code=401, detail="Your session is invalid or expired.")
    if not user_response.ok:
        raise HTTPException(
            status_code=503,
            detail="Authentication service is temporarily unavailable.",
        )

    try:
        user_id = user_response.json().get("id")
    except (ValueError, AttributeError):
        user_id = None
    if not isinstance(user_id, str) or not user_id:
        raise HTTPException(status_code=401, detail="Your session is invalid or expired.")

    try:
        profile_response = requests.get(
            f"{base_url}/rest/v1/profiles",
            params={
                "select": "role,subscription_status,subscription_plan,subscription_expires_at",
                "id": f"eq.{user_id}",
            },
            headers=headers,
            timeout=HTTP_TIMEOUT_SECONDS,
        )
    except requests.RequestException:
        raise HTTPException(
            status_code=503,
            detail="Account service is temporarily unavailable.",
        ) from None

    if not profile_response.ok:
        raise HTTPException(
            status_code=503,
            detail="Account service is temporarily unavailable.",
        )

    try:
        profiles = profile_response.json()
    except ValueError:
        profiles = None
    if not isinstance(profiles, list) or not profiles:
        raise HTTPException(
            status_code=403,
            detail="Your account profile is not ready. Contact an administrator.",
        )

    profile = profiles[0]
    if profile.get("role") != "admin":
        expiry = profile.get("subscription_expires_at")
        try:
            not_expired = not expiry or datetime.fromisoformat(
                expiry.replace("Z", "+00:00")
            ) > datetime.now(timezone.utc)
        except (AttributeError, TypeError, ValueError):
            not_expired = False

        if (
            profile.get("subscription_status") != "active"
            or profile.get("subscription_plan") not in ACTIVE_PLANS
            or not not_expired
        ):
            raise HTTPException(
                status_code=403,
                detail="An active subscription is required. Contact an administrator.",
            )

    request.state.supplyguard_user_id = user_id
