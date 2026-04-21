# ============================================================================
# PCredz Studio
# SQLite repository helpers
#
# Copyright (c) Ayman Elbanhawy - SoftwareMile.com
# Code updates and packaging work for the public GitHub edition.
# ============================================================================

"""Persist analyst sessions, findings, credentials, and notes to SQLite."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from .models import Credential, Finding


class Repository:
    """Small repository wrapper around the local SQLite case database."""

    def __init__(self, path: Path) -> None:
        # The desktop app should be able to launch from a clean checkout and
        # create its storage folder automatically on first start.
        path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        """Create every table required by the desktop workflow if absent."""

        self.conn.executescript(
            """
            create table if not exists sessions (
                id integer primary key autoincrement,
                name text not null,
                source text not null,
                created_at text default current_timestamp
            );
            create table if not exists findings (
                id integer primary key autoincrement,
                session_id integer,
                timestamp text,
                source text,
                destination text,
                protocol text,
                port text,
                event_type text,
                severity text,
                evidence text
            );
            create table if not exists credentials (
                id integer primary key autoincrement,
                session_id integer,
                timestamp text,
                source text,
                destination text,
                protocol text,
                port text,
                cred_type text,
                username text,
                password text,
                extra text
            );
            create table if not exists notes (
                id integer primary key autoincrement,
                session_id integer,
                tag text,
                note text,
                created_at text default current_timestamp
            );
            """
        )
        self.conn.commit()

    def create_session(self, name: str, source: str) -> int:
        """Create a new analysis session and return its database identifier."""

        cur = self.conn.execute("insert into sessions(name, source) values (?, ?)", (name, source))
        self.conn.commit()
        return int(cur.lastrowid)

    def add_finding(self, session_id: int | None, finding: Finding) -> None:
        """Append one finding row to the active case session."""

        self.conn.execute(
            """
            insert into findings(session_id, timestamp, source, destination, protocol, port, event_type, severity, evidence)
            values (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id,
                finding.timestamp,
                finding.source,
                finding.destination,
                finding.protocol,
                finding.port,
                finding.event_type,
                finding.severity,
                finding.evidence,
            ),
        )
        self.conn.commit()

    def add_credential(self, session_id: int | None, credential: Credential) -> None:
        """Append one extracted-credential row to the active case session."""

        self.conn.execute(
            """
            insert into credentials(session_id, timestamp, source, destination, protocol, port, cred_type, username, password, extra)
            values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id,
                credential.timestamp,
                credential.source,
                credential.destination,
                credential.protocol,
                credential.port,
                credential.cred_type,
                credential.username,
                credential.password,
                credential.extra,
            ),
        )
        self.conn.commit()

    def add_note(self, session_id: int | None, tag: str, note: str) -> None:
        """Persist analyst notes so exports can be regenerated later."""

        self.conn.execute("insert into notes(session_id, tag, note) values (?, ?, ?)", (session_id, tag, note))
        self.conn.commit()

    def get_credentials(self, session_id: int) -> list[Credential]:
        """Load all captured credentials for one stored session."""

        cur = self.conn.execute("select * from credentials where session_id = ?", (session_id,))
        return [Credential(**dict(row)) for row in cur.fetchall()]
