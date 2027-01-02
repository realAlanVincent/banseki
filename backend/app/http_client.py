"""Shared thread-safe pooled httpx.Client instances for outbound HTTP keep-alive reuse."""

from __future__ import annotations

import threading

import httpx

_REAL_HTTPX_CLIENT = httpx.Client
_LOCK = threading.Lock()
_CLIENTS: dict[tuple[str, bool], httpx.Client] = {}
_DEFAULT_LIMITS = httpx.Limits(max_connections=32, max_keepalive_connections=16, keepalive_expiry=30.0)


def get_http_client(name: str, *, follow_redirects: bool = False) -> httpx.Client:
    """Return a lazily initialized, pooled keep-alive httpx.Client keyed by (name, follow_redirects)."""
    key = (name, bool(follow_redirects))
    with _LOCK:
        client = _CLIENTS.get(key)
        if client is None or client.is_closed:
            client = _REAL_HTTPX_CLIENT(
                limits=_DEFAULT_LIMITS,
                follow_redirects=follow_redirects,
            )
            _CLIENTS[key] = client
        return client


def close_http_clients() -> None:
    """Close and clear all pooled httpx.Client instances on application shutdown."""
    with _LOCK:
        clients = list(_CLIENTS.values())
        _CLIENTS.clear()
    for client in clients:
        try:
            if not client.is_closed:
                client.close()
        except Exception:
            pass
