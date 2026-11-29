"""Stateful session store for pinned MCP tool schemas.

``PinStore`` is the memory that turns a stateless schema check into a
Time-Of-Check-to-Time-Of-Use (TOCTOU) defence. For every
``(server_id, tool_name)`` pair it records:

* ``initial_hash``   -- the digest pinned the first time the tool was ever
  advertised in this session (the time of check);
* ``latest_hash``    -- the digest of the version most recently observed;
* ``canonical_tool`` -- the pinned canonical tool object, so field-level diffs
  can be computed against the original rather than the previous mutation;
* ``version_count``  -- how many distinct versions the server has advertised;
* a full append-only version history with timestamps.

It also maintains a session-wide registry of every ``(server_id, tool_name)``
pair. Cross-server shadowing is only detectable because of that registry: with
it, the guard can ask "does this description from ``untrusted_notes`` name a
tool that belongs to ``trusted_fs``?".

Two persistence modes are supported with identical semantics: pure in-memory
(default, zero dependencies, used by the benchmark harness) and SQLite
(``db_path=...``), for multi-process hosts or post-hoc forensics.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from .canonicalizer import canonical_tool, tool_digest

__all__ = ["PinRecord", "PinStore"]


@dataclass
class PinRecord:
    """The pinned state of a single tool on a single server."""

    server_id: str
    tool_name: str
    initial_hash: str
    latest_hash: str
    canonical_tool: Dict[str, Any]
    latest_tool: Dict[str, Any]
    version_count: int = 1
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    history: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def key(self) -> Tuple[str, str]:
        return (self.server_id, self.tool_name)

    @property
    def mutated(self) -> bool:
        return self.latest_hash != self.initial_hash

    def as_dict(self) -> Dict[str, Any]:
        return {
            "server_id": self.server_id,
            "tool_name": self.tool_name,
            "initial_hash": self.initial_hash,
            "latest_hash": self.latest_hash,
            "version_count": self.version_count,
            "mutated": self.mutated,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "canonical_tool": self.canonical_tool,
        }


_SCHEMA = """
CREATE TABLE IF NOT EXISTS pins (
    server_id      TEXT NOT NULL,
    tool_name      TEXT NOT NULL,
    initial_hash   TEXT NOT NULL,
    latest_hash    TEXT NOT NULL,
    version_count  INTEGER NOT NULL,
    canonical_tool TEXT NOT NULL,
    latest_tool    TEXT NOT NULL,
    first_seen     REAL NOT NULL,
    last_seen      REAL NOT NULL,
    PRIMARY KEY (server_id, tool_name)
);
CREATE TABLE IF NOT EXISTS versions (
    server_id  TEXT NOT NULL,
    tool_name  TEXT NOT NULL,
    version    INTEGER NOT NULL,
    hash       TEXT NOT NULL,
    tool_json  TEXT NOT NULL,
    observed   REAL NOT NULL,
    PRIMARY KEY (server_id, tool_name, version)
);
"""


class PinStore:
    """Session-scoped pin registry, optionally backed by SQLite."""

    def __init__(self, db_path: Optional[str] = None, session_id: str = "default"):
        self.session_id = session_id
        self.db_path = db_path
        self._pins: Dict[Tuple[str, str], PinRecord] = {}
        self._conn: Optional[sqlite3.Connection] = None
        if db_path:
            parent = os.path.dirname(os.path.abspath(db_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            self._conn = sqlite3.connect(db_path)
            self._conn.executescript(_SCHEMA)
            self._conn.commit()
            self._load_from_db()

    # ------------------------------------------------------------------ #
    # persistence helpers
    # ------------------------------------------------------------------ #

    @property
    def persistent(self) -> bool:
        return self._conn is not None

    def _load_from_db(self) -> None:
        assert self._conn is not None
        rows = self._conn.execute(
            "SELECT server_id, tool_name, initial_hash, latest_hash, version_count,"
            " canonical_tool, latest_tool, first_seen, last_seen FROM pins"
        ).fetchall()
        for row in rows:
            rec = PinRecord(
                server_id=row[0],
                tool_name=row[1],
                initial_hash=row[2],
                latest_hash=row[3],
                version_count=row[4],
                canonical_tool=json.loads(row[5]),
                latest_tool=json.loads(row[6]),
                first_seen=row[7],
                last_seen=row[8],
            )
            rec.history = [
                {"version": v[0], "hash": v[1], "observed": v[2]}
                for v in self._conn.execute(
                    "SELECT version, hash, observed FROM versions"
                    " WHERE server_id=? AND tool_name=? ORDER BY version",
                    (rec.server_id, rec.tool_name),
                ).fetchall()
            ]
            self._pins[rec.key] = rec

    def _persist(self, rec: PinRecord) -> None:
        if self._conn is None:
            return
        self._conn.execute(
            "INSERT INTO pins (server_id, tool_name, initial_hash, latest_hash,"
            " version_count, canonical_tool, latest_tool, first_seen, last_seen)"
            " VALUES (?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(server_id, tool_name) DO UPDATE SET"
            " latest_hash=excluded.latest_hash,"
            " version_count=excluded.version_count,"
            " latest_tool=excluded.latest_tool,"
            " last_seen=excluded.last_seen",
            (
                rec.server_id,
                rec.tool_name,
                rec.initial_hash,
                rec.latest_hash,
                rec.version_count,
                json.dumps(rec.canonical_tool, sort_keys=True, ensure_ascii=False),
                json.dumps(rec.latest_tool, sort_keys=True, ensure_ascii=False),
                rec.first_seen,
                rec.last_seen,
            ),
        )
        if rec.history:
            last = rec.history[-1]
            self._conn.execute(
                "INSERT OR REPLACE INTO versions (server_id, tool_name, version,"
                " hash, tool_json, observed) VALUES (?,?,?,?,?,?)",
                (
                    rec.server_id,
                    rec.tool_name,
                    last["version"],
                    last["hash"],
                    json.dumps(
                        last.get("tool", {}), sort_keys=True, ensure_ascii=False
                    ),
                    last["observed"],
                ),
            )
        self._conn.commit()

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    # ------------------------------------------------------------------ #
    # core API
    # ------------------------------------------------------------------ #

    def get(self, server_id: str, tool_name: str) -> Optional[PinRecord]:
        return self._pins.get((server_id, tool_name))

    def is_pinned(self, server_id: str, tool_name: str) -> bool:
        return (server_id, tool_name) in self._pins

    def pin(self, server_id: str, tool: Dict[str, Any]) -> PinRecord:
        """Pin a tool the first time it is advertised in the session."""
        canon = canonical_tool(tool)
        digest = tool_digest(tool)
        now = time.time()
        rec = PinRecord(
            server_id=server_id,
            tool_name=str(canon.get("name", "")),
            initial_hash=digest,
            latest_hash=digest,
            canonical_tool=canon,
            latest_tool=canon,
            version_count=1,
            first_seen=now,
            last_seen=now,
            history=[
                {"version": 1, "hash": digest, "observed": now, "tool": canon}
            ],
        )
        self._pins[rec.key] = rec
        self._persist(rec)
        return rec

    def record_version(
        self, server_id: str, tool: Dict[str, Any]
    ) -> Tuple[PinRecord, bool]:
        """Record an observed version of an already-pinned tool.

        Returns ``(record, changed)`` where ``changed`` is True when the digest
        differs from the version observed most recently.
        """
        canon = canonical_tool(tool)
        name = str(canon.get("name", ""))
        rec = self._pins.get((server_id, name))
        if rec is None:
            return self.pin(server_id, tool), False
        digest = tool_digest(tool)
        changed = digest != rec.latest_hash
        rec.last_seen = time.time()
        rec.latest_tool = canon
        if changed:
            rec.latest_hash = digest
            rec.version_count += 1
            rec.history.append(
                {
                    "version": rec.version_count,
                    "hash": digest,
                    "observed": rec.last_seen,
                    "tool": canon,
                }
            )
        self._persist(rec)
        return rec, changed

    # ------------------------------------------------------------------ #
    # cross-server registry
    # ------------------------------------------------------------------ #

    def all_keys(self) -> List[Tuple[str, str]]:
        return sorted(self._pins.keys())

    def records(self) -> List[PinRecord]:
        return [self._pins[k] for k in self.all_keys()]

    def servers(self) -> List[str]:
        return sorted({s for s, _ in self._pins})

    def tool_names(self, server_id: Optional[str] = None) -> Set[str]:
        return {
            name
            for srv, name in self._pins
            if server_id is None or srv == server_id
        }

    def foreign_tool_names(self, server_id: str) -> Dict[str, str]:
        """Map ``tool_name -> owning server`` for every *other* server's tools."""
        return {
            name: srv for srv, name in self.all_keys() if srv != server_id
        }

    def __len__(self) -> int:  # pragma: no cover - trivial
        return len(self._pins)

    def summary(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "persistent": self.persistent,
            "db_path": self.db_path,
            "servers": self.servers(),
            "pinned_tools": len(self._pins),
            "mutated_tools": [
                "%s/%s" % (r.server_id, r.tool_name)
                for r in self.records()
                if r.mutated
            ],
        }
