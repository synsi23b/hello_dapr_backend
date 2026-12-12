from __future__ import annotations

import os
from typing import Any

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

_bearer = HTTPBearer(auto_error=False)


class TokenVerifier:
    """Verifies Bearer JWTs in either local dev (HS256) or Azure Entra ID (RS256 JWKS) mode."""

    def __init__(
        self,
        *,
        mode: str,
        dev_secret: str = "dev-local-secret-change-me-32-bytes!",
        audience: str = "hello-dapr-backend",
        issuer: str = "https://dev-local-issuer",
        tenant_id: str | None = None,
    ) -> None:
        self.mode = mode.strip().lower()
        self.dev_secret = dev_secret
        self.audience = audience
        self.issuer = issuer
        self._jwks_client: jwt.PyJWKClient | None = None

        if self.mode == "entra":
            if not tenant_id:
                raise ValueError("ENTRA_TENANT_ID is required when AUTH_MODE=entra")
            jwks_url = f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"
            self._jwks_client = jwt.PyJWKClient(jwks_url, cache_keys=True)
            if issuer == "https://dev-local-issuer":
                self.issuer = f"https://login.microsoftonline.com/{tenant_id}/v2.0"
        elif self.mode != "local":
            raise ValueError(f"Unsupported AUTH_MODE: {mode!r} (expected 'local' or 'entra')")

    def verify(self, token: str) -> dict[str, Any]:
        try:
            if self.mode == "local":
                return jwt.decode(
                    token,
                    self.dev_secret,
                    algorithms=["HS256"],
                    audience=self.audience,
                    issuer=self.issuer,
                )
            assert self._jwks_client is not None
            signing_key = self._jwks_client.get_signing_key_from_jwt(token)
            return jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                audience=self.audience,
                issuer=self.issuer,
            )
        except jwt.PyJWTError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid bearer token: {exc}",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc


def extract_actor(claims: dict[str, Any]) -> str:
    for field in ("preferred_username", "upn", "email", "name", "sub"):
        val = claims.get(field)
        if isinstance(val, str) and val.strip():
            return val.strip()
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Token missing actor identity claim (preferred_username, upn, email, name, or sub)",
    )


def create_token_verifier() -> TokenVerifier:
    mode = os.getenv("AUTH_MODE", "local")
    if mode.strip().lower() == "entra":
        return TokenVerifier(
            mode="entra",
            tenant_id=os.environ["ENTRA_TENANT_ID"],
            audience=os.environ["ENTRA_CLIENT_ID"],
            issuer=os.getenv(
                "ENTRA_ISSUER",
                f"https://login.microsoftonline.com/{os.environ['ENTRA_TENANT_ID']}/v2.0",
            ),
        )
    return TokenVerifier(
        mode="local",
        dev_secret=os.getenv("DEV_JWT_SECRET", "dev-local-secret-change-me-32-bytes!"),
        audience=os.getenv("DEV_JWT_AUDIENCE", "hello-dapr-backend"),
        issuer=os.getenv("DEV_JWT_ISSUER", "https://dev-local-issuer"),
    )


_verifier: TokenVerifier | None = None


def get_verifier() -> TokenVerifier:
    global _verifier
    if _verifier is None:
        _verifier = create_token_verifier()
    return _verifier


def get_current_actor(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> str:
    if creds is None or not creds.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization: Bearer <token>",
            headers={"WWW-Authenticate": "Bearer"},
        )
    claims = get_verifier().verify(creds.credentials)
    return extract_actor(claims)
