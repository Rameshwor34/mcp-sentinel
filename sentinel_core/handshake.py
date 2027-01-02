"""Exact version pinning for one bidirectional stdio connection."""

from datetime import date
from threading import Lock


def version_pin(text):
    if date.fromisoformat(text).isoformat() != text:
        raise ValueError("Expected a protocol date in YYYY-MM-DD format")
    return text


class Handshake:
    """Serialize transitions between the pipe reader and writer threads."""

    def __init__(self, version):
        self.version = version_pin(version)
        self.phase = "initial"
        self.request = None
        self.pings = set()
        self.lock = Lock()

    def client(self, msg):
        with self.lock:
            method = msg.get("method")
            if method == "initialize":
                if self.phase != "initial":
                    return "initialization_repeated"
                if (
                    type(msg.get("id")) not in (int, str)
                    or msg.get("params", {}).get("protocolVersion") != self.version
                ):
                    return "client_version_mismatch"
                self.request = msg["id"]
                self.phase = "offered"
                return None
            if method == "notifications/initialized":
                if self.phase != "accepted" or "id" in msg:
                    return "unexpected_initialization_notice"
                self.phase = "ready"
                return None
            if self.phase == "ready":
                return None
            if (
                method == "ping"
                and self.phase in ("offered", "accepted")
                and type(msg.get("id")) in (int, str)
                and msg["id"] != self.request
                and msg["id"] not in self.pings
                and len(self.pings) < 32
            ):
                self.pings.add(msg["id"])
                return None
            return "handshake_required"

    def server(self, msg):
        with self.lock:
            if self.phase == "ready":
                return None
            if "method" in msg:
                if msg["method"] == "notifications/message" and "id" not in msg:
                    return None
                return "handshake_required"
            if self.phase == "offered" and msg.get("id") == self.request:
                if "error" in msg:
                    self.phase = "failed"
                    return None
                result = msg.get("result")
                if (
                    not isinstance(result, dict)
                    or result.get("protocolVersion") != self.version
                    or not isinstance(result.get("capabilities"), dict)
                ):
                    self.phase = "failed"
                    return "server_version_mismatch"
                self.phase = "accepted"
                return "protocol_version_pinned"
            if msg.get("id") in self.pings:
                self.pings.remove(msg["id"])
                if "error" in msg or msg.get("result") == {}:
                    return None
            return "unexpected_initialize_result"
