import asyncio
import json
import math
import re
from contextvars import ContextVar
from pathlib import Path
from time import monotonic
from typing import Annotated, Any

import httpx
import jwt
from fastapi import Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from starlette.types import ASGIApp, Receive, Scope, Send


class AuthSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OIDC_", extra="ignore")
    issuer: str = "https://dev-31gjpwp8t8uq10e7.us.auth0.com/"
    audience: str = "https://flight-booking-api"
    jwks_uri: str = "https://dev-31gjpwp8t8uq10e7.us.auth0.com/.well-known/jwks.json"
    jwks_file: str = ""
    cache_seconds: float = Field(default=3600, gt=0)
    client_id: str = "Un4BvFmkjrqwWIwUStsWtVFLLk83DN4P"
    client_secret: SecretStr = SecretStr("")


# Request-local context is inherited by asyncio.gather, never stored in queue messages.
current_token: ContextVar[str | None] = ContextVar("access_token", default=None)
current_subject: ContextVar[str | None] = ContextVar("subject", default=None)


class Verifier:
    def __init__(self, settings: AuthSettings) -> None:
        self.settings = settings
        self.keys: dict[str, jwt.PyJWK] = {}
        self.loaded_at = 0.0
        self.lock = asyncio.Lock()

    async def verify(self, token: str) -> dict[str, Any]:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
            raise jwt.InvalidTokenError("Unknown key or algorithm")
        async with self.lock:
            if not self.keys or monotonic() - self.loaded_at >= self.settings.cache_seconds:
                if self.settings.jwks_file:
                    document = json.loads(
                        await asyncio.to_thread(Path(self.settings.jwks_file).read_text)
                    )
                else:
                    async with httpx.AsyncClient(timeout=5) as client:
                        response = await client.get(self.settings.jwks_uri)
                        response.raise_for_status()
                        document = response.json()
                self.keys = {
                    key["kid"]: jwt.PyJWK.from_dict(key, algorithm="RS256")
                    for key in document["keys"]
                    if key.get("kty") == "RSA"
                    and key.get("use", "sig") == "sig"
                    and key.get("alg", "RS256") == "RS256"
                }
                self.loaded_at = monotonic()
        if header.get("kid") not in self.keys:
            raise jwt.InvalidTokenError("Unknown key or algorithm")
        claims: dict[str, Any] = jwt.decode(
            token,
            self.keys[header["kid"]].key,
            algorithms=["RS256"],
            issuer=self.settings.issuer,
            audience=self.settings.audience,
            options={"require": ["exp", "iss", "aud", "sub"]},
        )
        subject = claims["sub"]
        if not isinstance(subject, str) or not subject.strip() or len(subject) > 80:
            raise jwt.InvalidTokenError("Invalid subject")
        return claims


class AuthMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self.settings = AuthSettings()
        self.verifier = Verifier(self.settings)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = scope.get("path", "")
        protected = path == "/api" or path.startswith(("/api/", "/internal/"))
        if (
            scope["type"] != "http"
            or not protected
            or path
            in (
                "/api/v1/authorize",
                "/api/v1/callback",
            )
        ):
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        parts = request.headers.get("authorization", "").split()
        try:
            if len(parts) != 2 or parts[0].lower() != "bearer":
                raise jwt.InvalidTokenError("Bearer token required")
            claims = await self.verifier.verify(parts[1])
            subject = claims["sub"]
            if subject.endswith("@clients"):
                permission_scope = claims.get("scope", "")
                if not isinstance(permission_scope, str):
                    raise jwt.InvalidTokenError("Invalid scope")
                allowed = (
                    scope["method"] == "PUT"
                    and re.fullmatch(
                        r"/internal/v1/(tickets/[0-9a-fA-F-]{36}/cancellation|"
                        r"privilege/operations/[0-9a-fA-F-]{36}/reversal)",
                        path,
                    )
                    and subject == self.settings.client_id + "@clients"
                    and "saga:compensate" in permission_scope.split()
                )
                subject = request.headers.get("x-actor-subject", "")
                if not allowed or not subject.strip() or len(subject) > 80:
                    raise jwt.InvalidTokenError("Service token not permitted")
            scope.setdefault("state", {})["subject"] = subject
        except (jwt.PyJWTError, ValueError, KeyError, TypeError):
            await JSONResponse(
                {"message": "Unauthorized"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )(scope, receive, send)
            return
        except (httpx.HTTPError, OSError):
            await JSONResponse({"message": "Authentication keys unavailable"}, status_code=503)(
                scope, receive, send
            )
            return
        token_context = current_token.set(parts[1])
        subject_context = current_subject.set(subject)
        try:
            await self.app(scope, receive, send)
        finally:
            current_token.reset(token_context)
            current_subject.reset(subject_context)


bearer = HTTPBearer(auto_error=False)


def username(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> str:
    subject = getattr(request.state, "subject", None)
    if not isinstance(subject, str):
        raise HTTPException(401, "Unauthorized", headers={"WWW-Authenticate": "Bearer"})
    return subject


class ServiceCredentials:
    """Obtain a short-lived service token for background compensation only."""

    def __init__(self) -> None:
        self.settings = AuthSettings()
        self.token = ""
        self.expires_at = 0.0
        self.lock = asyncio.Lock()

    async def headers(self, subject: str | None) -> dict[str, str]:
        token = current_token.get()
        if token is not None:
            return {"Authorization": f"Bearer {token}"}
        if not subject or not self.settings.client_secret.get_secret_value():
            raise RuntimeError("Background compensation requires OIDC_CLIENT_SECRET")
        async with self.lock:
            if monotonic() >= self.expires_at:
                async with httpx.AsyncClient(timeout=5) as client:
                    response = await client.post(
                        self.settings.issuer.rstrip("/") + "/oauth/token",
                        json={
                            "grant_type": "client_credentials",
                            "client_id": self.settings.client_id,
                            "client_secret": self.settings.client_secret.get_secret_value(),
                            "audience": self.settings.audience,
                            "scope": "saga:compensate",
                        },
                    )
                    response.raise_for_status()
                    result = response.json()
                lifetime = float(result["expires_in"])
                if (
                    not isinstance(result["access_token"], str)
                    or not result["access_token"]
                    or not math.isfinite(lifetime)
                    or lifetime <= 0
                ):
                    raise ValueError("Invalid service token response")
                self.token = result["access_token"]
                self.expires_at = monotonic() + max(0, lifetime - 30)
        return {"Authorization": f"Bearer {self.token}", "X-Actor-Subject": subject}


def install_openapi(app: Any) -> None:
    original = app.openapi

    def schema() -> dict[str, Any]:
        document: dict[str, Any] = original()
        document.setdefault("components", {}).setdefault("securitySchemes", {})["HTTPBearer"] = {
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "JWT",
        }
        for path, methods in document["paths"].items():
            if path.startswith(("/api/", "/internal/")) and path not in (
                "/api/v1/authorize",
                "/api/v1/callback",
            ):
                for operation in methods.values():
                    operation["security"] = [{"HTTPBearer": []}]
                    operation.setdefault("responses", {})["401"] = {
                        "description": "Invalid or missing access token"
                    }
        return document


    app.openapi = schema
