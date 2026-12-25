import json
from unittest.mock import AsyncMock

import httpx
import jwt
import pytest
from booking_auth.security import (
    AuthMiddleware,
    AuthSettings,
    ServiceCredentials,
    Verifier,
    current_token,
)
from fastapi import FastAPI, Request

from auth_test_support import JWKS, KEY, token


def app() -> FastAPI:
    api = FastAPI()
    api.add_middleware(AuthMiddleware)

    @api.get("/api/test")
    async def protected(request: Request) -> dict[str, str]:
        return {"sub": request.state.subject}

    @api.get("/manage/health")
    async def health() -> dict[str, str]:
        return {"status": "UP"}

    @api.put("/internal/v1/privilege/operations/049161bb-badd-4fa8-9d90-87c9a82b0668/reversal")
    async def refund(request: Request) -> dict[str, str]:
        return {"sub": request.state.subject}

    return api


async def test_missing_and_invalid_tokens_are_401_and_health_is_public() -> None:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app()), base_url="http://test"
    ) as client:
        for value in [
            "",
            "Basic abc",
            "Bearer invalid",
            "Bearer " + token(exp=1),
            "Bearer " + token(aud="wrong"),
            "Bearer " + token(iss="wrong"),
        ]:
            response = await client.get(
                "/api/test", headers={"Authorization": value, "X-User-Name": "alice"}
            )
            assert response.status_code == 401
            assert response.headers["WWW-Authenticate"] == "Bearer"
        assert (await client.get("/manage/health")).status_code == 200


async def test_valid_jwt_subject_overrides_spoofed_headers() -> None:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app()), base_url="http://test"
    ) as client:
        response = await client.get(
            "/api/test",
            headers={
                "Authorization": "Bearer " + token("alice"),
                "X-User-Name": "bob",
                "X-Actor-Subject": "bob",
            },
        )
        assert response.json() == {"sub": "alice"}
    assert current_token.get() is None


async def test_signature_is_checked() -> None:
    value = token().split(".")
    payload = value[1]
    value[1] = payload[:-1] + ("A" if payload[-1] != "A" else "B")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app()), base_url="http://test"
    ) as client:
        assert (
            await client.get("/api/test", headers={"Authorization": "Bearer " + ".".join(value)})
        ).status_code == 401


async def test_jwks_are_cached_and_unknown_keys_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OIDC_JWKS_FILE", "")
    response = httpx.Response(200, json=JWKS, request=httpx.Request("GET", "https://issuer/jwks"))
    get = AsyncMock(return_value=response)
    monkeypatch.setattr(httpx.AsyncClient, "get", get)
    verifier = Verifier(AuthSettings())
    await verifier.verify(token())
    await verifier.verify(token())
    assert get.await_count == 1
    unknown = jwt.encode({"sub": "alice"}, KEY, algorithm="RS256", headers={"kid": "missing"})
    with pytest.raises(jwt.InvalidTokenError):
        await verifier.verify(unknown)
    assert get.await_count == 1


async def test_service_token_is_restricted_to_compensation() -> None:
    settings = AuthSettings()
    machine = token(settings.client_id + "@clients", scope="saga:compensate")
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app()), base_url="http://test"
    ) as client:
        headers = {"Authorization": "Bearer " + machine, "X-Actor-Subject": "alice"}
        assert (await client.get("/api/test", headers=headers)).status_code == 401
        path = "/internal/v1/privilege/operations/049161bb-badd-4fa8-9d90-87c9a82b0668/reversal"
        assert (await client.put(path, headers=headers)).json() == {"sub": "alice"}
        headers["Authorization"] = "Bearer " + token(settings.client_id + "@clients", scope="")
        assert (await client.put(path, headers=headers)).status_code == 401


async def test_outbound_tokens_forwarded_and_background_credentials_cached(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OIDC_CLIENT_SECRET", "test-secret")
    credentials = ServiceCredentials()
    value = token()
    context = current_token.set(value)
    try:
        assert await credentials.headers("alice") == {"Authorization": "Bearer " + value}
    finally:
        current_token.reset(context)
    response = httpx.Response(
        200,
        json={"access_token": "service-token", "expires_in": 3600},
        request=httpx.Request("POST", "https://issuer/oauth/token"),
    )
    post = AsyncMock(return_value=response)
    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    for _ in range(2):
        result = await credentials.headers("alice")
        assert result == {"Authorization": "Bearer service-token", "X-Actor-Subject": "alice"}
    assert post.await_count == 1
    assert json.loads(json.dumps(post.call_args.kwargs["json"]))["scope"] == "saga:compensate"
