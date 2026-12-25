import json
from pathlib import Path

import pytest
from booking_auth.security import ServiceCredentials, current_token

from auth_test_support import JWKS, token


@pytest.fixture(autouse=True)
def authentication_keys(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, request: pytest.FixtureRequest
) -> None:
    path = tmp_path / "jwks.json"
    path.write_text(json.dumps(JWKS))
    monkeypatch.setenv("OIDC_JWKS_FILE", str(path))
    # Existing HTTP adapter unit tests call adapters without an inbound request.
    # Supply signed user credentials there; authentication tests exercise real M2M.
    if request.node.path.name != "test_auth.py":

        async def test_headers(self: ServiceCredentials, subject: str | None) -> dict[str, str]:
            return {"Authorization": "Bearer " + (current_token.get() or token(subject or "alice"))}

        monkeypatch.setattr(ServiceCredentials, "headers", test_headers)
