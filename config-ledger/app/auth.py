from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

_bearer = HTTPBearer(auto_error=False)
@dataclass(frozen=True)
class AuthenticatedActor:
    actor: str
    roles: tuple[str, ...] = ()




class Authenticator:
    """Verifies Bearer JWTs (local HS256 or Azure Entra ID RS256 JWKS) and resolves the Actor."""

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

    @classmethod
    def from_env(cls) -> Authenticator:
        mode = os.getenv("AUTH_MODE", "local")
        if mode.strip().lower() == "entra":
            tenant_id = os.environ["ENTRA_TENANT_ID"]
            return cls(
                mode="entra",
                tenant_id=tenant_id,
                audience=os.environ["ENTRA_CLIENT_ID"],
                issuer=os.getenv(
                    "ENTRA_ISSUER",
                    f"https://login.microsoftonline.com/{tenant_id}/v2.0",
                ),
            )
        return cls(
            mode="local",
            dev_secret=os.getenv("DEV_JWT_SECRET", "dev-local-secret-change-me-32-bytes!"),
            audience=os.getenv("DEV_JWT_AUDIENCE", "hello-dapr-backend"),
            issuer=os.getenv("DEV_JWT_ISSUER", "https://dev-local-issuer"),
        )

    def authenticate(self, token: str) -> AuthenticatedActor:
        try:
            if self.mode == "local":
                claims: dict[str, Any] = jwt.decode(
                    token,
                    self.dev_secret,
                    algorithms=["HS256"],
                    audience=self.audience,
                    issuer=self.issuer,
                )
            else:
                assert self._jwks_client is not None
                signing_key = self._jwks_client.get_signing_key_from_jwt(token)
                claims = jwt.decode(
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

        actor: str | None = None
        for field in ("preferred_username", "upn", "email", "name", "sub"):
            val = claims.get(field)
            if isinstance(val, str) and val.strip():
                actor = val.strip()
                break
        if actor is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token missing actor identity claim (preferred_username, upn, email, name, or sub)",
            )

        raw_roles = claims.get("roles")
        if isinstance(raw_roles, list):
            roles = tuple(r.strip() for r in raw_roles if isinstance(r, str) and r.strip())
        elif isinstance(raw_roles, str):
            roles = tuple(r.strip() for r in raw_roles.split() if r.strip())
        else:
            roles = ()

        return AuthenticatedActor(actor=actor, roles=roles)


def get_current_actor(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> AuthenticatedActor:
    if creds is None or not creds.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization: Bearer <token>",
            headers={"WWW-Authenticate": "Bearer"},
        )
    authenticator: Authenticator = request.app.state.authenticator
    return authenticator.authenticate(creds.credentials)


def require_roles(*allowed_roles: str) -> Callable[[AuthenticatedActor], AuthenticatedActor]:
    def _check(current: AuthenticatedActor = Depends(get_current_actor)) -> AuthenticatedActor:
        if not any(role in current.roles for role in allowed_roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required role (expected one of: {', '.join(allowed_roles)})",
            )
        return current

    return _check
