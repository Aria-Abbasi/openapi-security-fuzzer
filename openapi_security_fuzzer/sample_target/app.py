"""Intentionally vulnerable FastAPI service.

Seeded bugs:

* BOLA/IDOR: GET, PUT and DELETE on /items/{item_id} never check ownership.
* SQL injection: GET /search concatenates the q parameter into a LIKE query.
* SSTI: POST /preview renders a caller-supplied Jinja2 template.

Everything else (token auth, ownership-filtered listing, parameterized writes)
is implemented properly so the negative tests are meaningful.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Query, Request, status
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jinja2 import Template
from pydantic import BaseModel, Field

from ..logging_setup import get_logger

logger = get_logger("sample_target")
PBKDF2_ROUNDS = 120_000
TOKEN_TTL_SECONDS = 3600
DEMO_USERS = {"alice": "alice-password", "bob": "bob-password"}
DEMO_ITEMS = (
    ("widget", "alice primary widget", 100, "alice"),
    ("gadget", "alice calibration gadget", 250, "alice"),
    ("widget pro", "bob premium widget", 750, "bob"),
    ("secret orb", "bob confidential orb", 1200, "bob"),
    ("bob vault", "bob private vault", 9999, "bob"),
)
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    salt TEXT NOT NULL,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    price INTEGER NOT NULL DEFAULT 0,
    owner TEXT NOT NULL
);
"""

bearer_scheme = HTTPBearer(auto_error=False, description="Demo bearer token from POST /auth/token")


class TargetError(Exception):
    """Structured error returned by the demo target."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.headers = headers or {}


class ErrorBody(BaseModel):
    code: str
    message: str


class ErrorEnvelope(BaseModel):
    error: ErrorBody


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = TOKEN_TTL_SECONDS


class ItemCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    price: int = Field(default=0, ge=0, le=1_000_000)


class ItemUpdate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    price: int = Field(default=0, ge=0, le=1_000_000)


class Item(ItemCreate):
    id: int
    owner: str


class SearchHit(BaseModel):
    id: int
    name: str
    owner: str
    price: int


class SearchResponse(BaseModel):
    results: list[SearchHit]
    count: int


class PreviewRequest(BaseModel):
    template: str = Field(min_length=1, max_length=500)


class PreviewResponse(BaseModel):
    rendered: str


class MeResponse(BaseModel):
    username: str
    items: int


class HealthResponse(BaseModel):
    status: str
    items: int


AUTH_RESPONSES: dict[int, dict[str, Any]] = {
    401: {"model": ErrorEnvelope, "description": "Missing or invalid bearer token"},
    404: {"model": ErrorEnvelope, "description": "Resource not found"},
}


def _hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ROUNDS
    ).hex()


def _b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def issue_token(username: str, secret: str, *, ttl: int = TOKEN_TTL_SECONDS) -> str:
    now = int(time.time())
    payload = {
        "sub": username,
        "iat": now,
        "exp": now + ttl,
    }
    encoded = _b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signature = hmac.new(secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).digest()
    return f"{encoded}.{_b64encode(signature)}"


def verify_token(token: str, secret: str) -> str | None:
    if token.count(".") != 1:
        return None
    encoded, signature = token.split(".", 1)
    expected = hmac.new(
        secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256
    ).digest()
    try:
        provided = _b64decode(signature)
    except (ValueError, binascii.Error):
        return None
    if not hmac.compare_digest(expected, provided):
        return None
    try:
        payload = json.loads(_b64decode(encoded))
    except (ValueError, binascii.Error):
        return None
    if not isinstance(payload, dict):
        return None
    username = payload.get("sub")
    expires = payload.get("exp")
    if not isinstance(username, str) or not isinstance(expires, int):
        return None
    if expires < int(time.time()):
        return None
    return username


class SampleStore:
    """SQLite store for the demo target; seeds itself on first use."""

    def __init__(self, path: str | Path) -> None:
        if str(path) == ":memory:":
            raise ValueError("the demo target needs a file-backed SQLite database")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._initialized = False

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        self.initialize()
        connection = sqlite3.connect(str(self.path), timeout=10.0, check_same_thread=False)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 5000")
        try:
            yield connection
            connection.commit()
        except sqlite3.Error:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        if self._initialized:
            return
        with self._lock:
            if self._initialized:
                return
            connection = sqlite3.connect(str(self.path), timeout=10.0)
            connection.row_factory = sqlite3.Row
            try:
                connection.executescript(SCHEMA)
                users = connection.execute("SELECT COUNT(*) AS total FROM users").fetchone()
                if int(users["total"]) == 0:
                    for username, password in DEMO_USERS.items():
                        salt = os.urandom(16).hex()
                        connection.execute(
                            "INSERT INTO users (username, salt, password_hash) VALUES (?, ?, ?)",
                            (username, salt, _hash_password(password, salt)),
                        )
                items = connection.execute("SELECT COUNT(*) AS total FROM items").fetchone()
                if int(items["total"]) == 0:
                    connection.executemany(
                        "INSERT INTO items (name, description, price, owner) VALUES (?, ?, ?, ?)",
                        DEMO_ITEMS,
                    )
                connection.commit()
            finally:
                connection.close()
            self._initialized = True

    def authenticate(self, username: str, password: str) -> bool:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT salt, password_hash FROM users WHERE username = ?", (username,)
            ).fetchone()
        salt = row["salt"] if row else "00" * 16
        expected = row["password_hash"] if row else _hash_password("invalid-account", salt)
        provided = _hash_password(password, salt)
        if not hmac.compare_digest(expected, provided):
            return False
        return row is not None

    def item_count(self) -> int:
        with self.connect() as connection:
            row = connection.execute("SELECT COUNT(*) AS total FROM items").fetchone()
        return int(row["total"])

    def item_count_for(self, owner: str) -> int:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS total FROM items WHERE owner = ?", (owner,)
            ).fetchone()
        return int(row["total"])

    def list_items(self, owner: str) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT id, name, description, price, owner FROM items WHERE owner = ? ORDER BY id",
                (owner,),
            ).fetchall()
        return [dict(row) for row in rows]

    def create_item(self, owner: str, name: str, description: str, price: int) -> dict[str, Any]:
        with self.connect() as connection:
            cursor = connection.execute(
                "INSERT INTO items (name, description, price, owner) VALUES (?, ?, ?, ?)",
                (name, description, price, owner),
            )
            item_id = int(cursor.lastrowid)
            row = connection.execute(
                "SELECT id, name, description, price, owner FROM items WHERE id = ?", (item_id,)
            ).fetchone()
        return dict(row)

    def get_item(self, item_id: int) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT id, name, description, price, owner FROM items WHERE id = ?", (item_id,)
            ).fetchone()
        return dict(row) if row else None

    def update_item(
        self, item_id: int, name: str, description: str, price: int
    ) -> dict[str, Any] | None:
        with self.connect() as connection:
            cursor = connection.execute(
                "UPDATE items SET name = ?, description = ?, price = ? WHERE id = ?",
                (name, description, price, item_id),
            )
            if cursor.rowcount == 0:
                return None
            row = connection.execute(
                "SELECT id, name, description, price, owner FROM items WHERE id = ?", (item_id,)
            ).fetchone()
        return dict(row) if row else None

    def delete_item(self, item_id: int) -> bool:
        with self.connect() as connection:
            cursor = connection.execute("DELETE FROM items WHERE id = ?", (item_id,))
            return cursor.rowcount > 0

    def search(self, q: str) -> list[dict[str, Any]]:
        query = (
            "SELECT id, name, owner, price FROM items WHERE name LIKE '%" + q + "%' ORDER BY id"
        )
        with self.connect() as connection:
            rows = connection.execute(query).fetchall()
        return [dict(row) for row in rows]


def create_app(db_path: str | Path | None = None, secret: str | None = None) -> FastAPI:
    store = SampleStore(
        db_path or os.environ.get("OSF_SAMPLE_DB", "sample_target.db")
    )
    token_secret = secret or os.environ.get("OSF_SAMPLE_SECRET", "local-demo-secret-change-me")

    app = FastAPI(
        title="Vulnerable Sample Target",
        version="1.0.0",
        description=(
            "Intentionally vulnerable API used to prove that the fuzzer's BOLA, SQL injection "
            "and template injection detectors find real bugs. Never deploy this service."
        ),
    )
    app.state.store = store
    app.state.secret = token_secret

    def current_user(
        request: Request,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> str:
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise TargetError(
                status.HTTP_401_UNAUTHORIZED,
                "missing_token",
                "Authorization: Bearer <token> is required",
                {"WWW-Authenticate": "Bearer"},
            )
        username = verify_token(credentials.credentials, request.app.state.secret)
        if username is None:
            raise TargetError(
                status.HTTP_401_UNAUTHORIZED,
                "invalid_token",
                "token is invalid or expired",
                {"WWW-Authenticate": "Bearer"},
            )
        return username

    @app.exception_handler(TargetError)
    async def target_error_handler(request: Request, exc: TargetError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": exc.code, "message": exc.message}},
            headers=exc.headers,
        )

    @app.exception_handler(sqlite3.Error)
    async def database_error_handler(request: Request, exc: sqlite3.Error) -> JSONResponse:
        logger.warning(
            "demo query failed",
            extra={"path": request.url.path, "error": type(exc).__name__},
        )
        return JSONResponse(
            status_code=500,
            content={"error": {"code": "database_error", "message": "query execution failed"}},
        )

    @app.get("/healthz", response_model=HealthResponse, tags=["system"])
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "items": store.item_count()}

    @app.post(
        "/auth/token", response_model=TokenResponse, tags=["auth"], responses=AUTH_RESPONSES
    )
    def login(payload: LoginRequest) -> dict[str, Any]:
        if not store.authenticate(payload.username, payload.password):
            raise TargetError(
                status.HTTP_401_UNAUTHORIZED,
                "invalid_credentials",
                "username or password is incorrect",
                {"WWW-Authenticate": "Bearer"},
            )
        return {
            "access_token": issue_token(payload.username, token_secret),
            "token_type": "bearer",
            "expires_in": TOKEN_TTL_SECONDS,
        }

    @app.get("/me", response_model=MeResponse, tags=["identity"], responses=AUTH_RESPONSES)
    def me(username: str = Depends(current_user)) -> dict[str, Any]:
        return {"username": username, "items": store.item_count_for(username)}

    @app.get("/items", response_model=list[Item], tags=["items"], responses=AUTH_RESPONSES)
    def list_items(username: str = Depends(current_user)) -> list[dict[str, Any]]:
        return store.list_items(username)

    @app.post(
        "/items",
        response_model=Item,
        status_code=status.HTTP_201_CREATED,
        tags=["items"],
        responses=AUTH_RESPONSES,
    )
    def create_item(payload: ItemCreate, username: str = Depends(current_user)) -> dict[str, Any]:
        return store.create_item(username, payload.name, payload.description, payload.price)

    @app.get(
        "/items/{item_id}", response_model=Item, tags=["items"], responses=AUTH_RESPONSES
    )
    def read_item(item_id: int, username: str = Depends(current_user)) -> dict[str, Any]:
        item = store.get_item(item_id)
        if item is None:
            raise TargetError(404, "item_not_found", f"item {item_id} does not exist")
        return item

    @app.put(
        "/items/{item_id}", response_model=Item, tags=["items"], responses=AUTH_RESPONSES
    )
    def update_item(
        item_id: int, payload: ItemUpdate, username: str = Depends(current_user)
    ) -> dict[str, Any]:
        item = store.update_item(item_id, payload.name, payload.description, payload.price)
        if item is None:
            raise TargetError(404, "item_not_found", f"item {item_id} does not exist")
        return item

    @app.delete(
        "/items/{item_id}", status_code=status.HTTP_204_NO_CONTENT, tags=["items"], responses=AUTH_RESPONSES
    )
    def delete_item(item_id: int, username: str = Depends(current_user)) -> None:
        if not store.delete_item(item_id):
            raise TargetError(404, "item_not_found", f"item {item_id} does not exist")
        return None

    @app.get(
        "/search", response_model=SearchResponse, tags=["search"], responses=AUTH_RESPONSES
    )
    def search(
        q: str = Query(min_length=1, max_length=200),
        username: str = Depends(current_user),
    ) -> dict[str, Any]:
        results = store.search(q)
        return {"results": results, "count": len(results)}

    @app.post(
        "/preview", response_model=PreviewResponse, tags=["content"], responses=AUTH_RESPONSES
    )
    def preview(payload: PreviewRequest, username: str = Depends(current_user)) -> dict[str, Any]:
        rendered = Template(payload.template).render()
        return {"rendered": rendered[:2000]}

    return app


app = create_app()
