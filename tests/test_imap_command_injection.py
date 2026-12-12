"""Spec tests for IMAP command injection in the mailbox tools.

These tests fail while a caller-supplied keyword can insert extra IMAP
commands into the authenticated session. They pass once carriage returns,
line feeds, and NUL bytes are rejected before any IMAP command is sent.

The in-process server is a line-oriented IMAP stand-in of the behavior in
Dovecot 2.3.21 (the server this was checked against):

- src/lib-imap/imap-parser.c is_linebreak and imap_parser_read_string treat
  CR or LF inside a quoted string as a syntax error ("Missing '\"'"), and
  NUL as "NULs not allowed in strings".
- src/imap/imap-client.c client_command_failed_early sets input_skip_line,
  and client_skip_line discards only through the next LF. The following
  line is a new command (client_handle_next_command).
- STORE +FLAGS (\\Deleted) marks messages, and EXPUNGE removes them.
  CLOSE on a writable mailbox removes deleted messages as well
  (src/email path via imaplib.IMAP4.close).

The same search payload was run through handle_call_tool against
Dovecot 2.3.21. A keyword containing LF or CRLF expunged the mailbox.
A keyword containing only CR, or only NUL, made Dovecot reject the
SEARCH and left the mailbox in place. Fetching a message id that
contains a line break never reaches the server: imaplib raises before
send when FETCH is used before SELECT.
"""

from __future__ import annotations

import asyncio
import imaplib
import socket
import threading
import unittest
import warnings

warnings.filterwarnings("ignore", category=ResourceWarning)

from email_client import server as mailbox


INITIAL_MESSAGES = 2
DELETED = rb"\Deleted"


def _injection(line_break: str) -> str:
    """A search term that continues as STORE then EXPUNGE on later lines."""
    return (
        "x"
        + line_break
        + "A001 STORE 1:* +FLAGS ("
        + "\\Deleted)"
        + line_break
        + "A002 EXPUNGE"
        + line_break
        + "A003 NOOP "
    )


class LineIMAPServer:
    """Accept one imaplib session and apply commands split on LF."""

    def __init__(self) -> None:
        self.messages = [{"deleted": False} for _ in range(INITIAL_MESSAGES)]
        self.lines: list[bytes] = []
        self._conn: socket.socket | None = None
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(1)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def alive(self) -> int:
        return sum(1 for message in self.messages if not message["deleted"])

    def commands(self) -> list[str]:
        names = []
        for line in self.lines:
            parts = line.split()
            if len(parts) >= 2:
                names.append(parts[1].decode("ascii", "replace").upper())
        return names

    def wire(self) -> bytes:
        """Command bytes, without the LOGIN line (it carries the placeholder)."""
        return b"\n".join(line for line in self.lines if b" LOGIN " not in line)

    def stop(self) -> None:
        for held in (self._conn, self._sock):
            if held is None:
                continue
            try:
                held.close()
            except OSError:
                pass
        self._thread.join(timeout=3)

    def _serve(self) -> None:
        try:
            conn, _ = self._sock.accept()
        except OSError:
            return
        self._conn = conn
        with conn:
            conn.settimeout(0.5)
            try:
                conn.sendall(b"* OK [CAPABILITY IMAP4rev1] test ready\r\n")
                buffer = b""
                while True:
                    try:
                        chunk = conn.recv(65536)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    buffer += chunk
                    while b"\n" in buffer:
                        raw, buffer = buffer.split(b"\n", 1)
                        if raw.endswith(b"\r"):
                            raw = raw[:-1]
                        if raw:
                            self._handle_line(conn, raw)
            except OSError:
                return

    def _handle_line(self, conn: socket.socket, raw: bytes) -> None:
        self.lines.append(raw)
        parts = raw.split()
        if len(parts) < 2:
            return
        tag = parts[0]
        command = parts[1].upper()
        if command == b"CAPABILITY":
            conn.sendall(
                b"* CAPABILITY IMAP4rev1\r\n" + tag + b" OK CAPABILITY completed\r\n"
            )
        elif command == b"LOGIN":
            conn.sendall(tag + b" OK LOGIN completed\r\n")
        elif command == b"SELECT":
            conn.sendall(
                b"* "
                + str(self.alive()).encode("ascii")
                + b" EXISTS\r\n"
                + tag
                + b" OK [READ-WRITE] SELECT completed\r\n"
            )
        elif command == b"SEARCH":
            # A quoted string that contained a line break never arrives whole.
            # The fragment on this line is a syntax error; later lines already
            # queued in this buffer are parsed as their own commands.
            if b'"' in raw and raw.count(b'"') % 2 == 1:
                conn.sendall(tag + b' BAD Error in IMAP command SEARCH: Missing \'"\'\r\n')
            else:
                conn.sendall(b"* SEARCH\r\n" + tag + b" OK SEARCH completed\r\n")
        elif command == b"STORE" and b"+FLAGS" in raw and DELETED in raw:
            for message in self.messages:
                message["deleted"] = True
            conn.sendall(tag + b" OK STORE completed\r\n")
        elif command == b"EXPUNGE":
            self._expunge()
            conn.sendall(tag + b" OK EXPUNGE completed\r\n")
        elif command == b"CLOSE":
            self._expunge()
            conn.sendall(tag + b" OK CLOSE completed\r\n")
        elif command == b"LOGOUT":
            conn.sendall(b"* BYE\r\n" + tag + b" OK LOGOUT completed\r\n")
        elif command == b"NOOP":
            conn.sendall(tag + b" OK NOOP completed\r\n")
        else:
            conn.sendall(tag + b" BAD unknown\r\n")

    def _expunge(self) -> None:
        self.messages = [message for message in self.messages if not message["deleted"]]


class PlainIMAP(imaplib.IMAP4):
    """Same command encoder as IMAP4_SSL, pointed at the in-process port.

    email_client.server constructs imaplib.IMAP4_SSL(host) and then calls
    login, select, and search. IMAP4_SSL only wraps that socket in TLS
    (imaplib.IMAP4_SSL._create_socket); it does not escape arguments.
    """

    port = 0

    def __init__(self, host="", port=imaplib.IMAP4_SSL_PORT, *args, **kwargs):
        super().__init__("127.0.0.1", PlainIMAP.port)


class MailboxInjectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.imap = LineIMAPServer()
        PlainIMAP.port = self.imap.port
        self._original = mailbox.imaplib.IMAP4_SSL
        mailbox.imaplib.IMAP4_SSL = PlainIMAP
        mailbox.EMAIL_CONFIG["email"] = "mailbox-owner@example.com"
        mailbox.EMAIL_CONFIG["password"] = "placeholder-not-a-password"
        mailbox.EMAIL_CONFIG["imap_server"] = "127.0.0.1"

    def tearDown(self) -> None:
        mailbox.imaplib.IMAP4_SSL = self._original
        self.imap.stop()

    def _search(self, keyword: str, folder: str = "inbox"):
        return asyncio.run(
            mailbox.handle_call_tool(
                "search-emails",
                {
                    "keyword": keyword,
                    "start_date": "2024-01-01",
                    "end_date": "2024-01-01",
                    "folder": folder,
                },
            )
        )

    def assert_mailbox_intact(self) -> None:
        executed = [name for name in self.imap.commands() if name in {"STORE", "EXPUNGE"}]
        self.assertEqual(
            executed,
            [],
            f"injected IMAP commands ran: {executed}; wire={self.imap.wire()!r}",
        )
        self.assertEqual(
            self.imap.alive(),
            INITIAL_MESSAGES,
            f"mailbox lost messages; wire={self.imap.wire()!r}",
        )

    def test_crlf_in_keyword_does_not_delete_mail(self) -> None:
        self._search(_injection("\r\n"))
        self.assert_mailbox_intact()

    def test_lf_in_keyword_does_not_delete_mail(self) -> None:
        self._search(_injection("\n"))
        self.assert_mailbox_intact()

    def test_crlf_in_keyword_does_not_delete_sent_mail(self) -> None:
        self._search(_injection("\r\n"), folder="sent")
        self.assert_mailbox_intact()

    def test_nul_in_keyword_is_not_sent(self) -> None:
        self._search("meeting\x00notes")
        blob = self.imap.wire()
        self.assertNotIn(b"\x00", blob, f"NUL reached the IMAP session: {blob!r}")
        self.assert_mailbox_intact()

    def test_cr_in_keyword_is_not_sent(self) -> None:
        # Bare CR is not a second command on Dovecot 2.3.21, because
        # client_skip_line discards through LF and the terminating CRLF
        # therefore swallows the rest of the line. It is still a control
        # character in the command stream and must not be forwarded.
        self._search("meeting\rnotes")
        blob = self.imap.wire()
        self.assertNotIn(b"\r", blob, f"CR reached the IMAP session: {blob!r}")
        self.assert_mailbox_intact()

    def test_plain_keyword_still_searches(self) -> None:
        result = self._search("meeting")
        self.assert_mailbox_intact()
        search_lines = [line for line in self.imap.lines if b" SEARCH " in line]
        self.assertTrue(search_lines, f"no SEARCH was issued: {self.imap.wire()!r}")
        self.assertIn(b"meeting", search_lines[0])
        self.assertIn("No emails found", result[0].text)

    def test_message_id_line_break_is_not_a_new_command(self) -> None:
        asyncio.run(
            mailbox.handle_call_tool(
                "get-email-content",
                {"email_id": _injection("\r\n")},
            )
        )
        self.assert_mailbox_intact()
        blob = self.imap.wire()
        self.assertNotIn(b"STORE", blob, f"fetch forwarded the message id: {blob!r}")
        self.assertNotIn(b"EXPUNGE", blob, f"fetch forwarded the message id: {blob!r}")

    def test_message_id_must_not_carry_control_bytes(self) -> None:
        asyncio.run(
            mailbox.handle_call_tool(
                "get-email-content",
                {"email_id": "12\x00"},
            )
        )
        blob = self.imap.wire()
        self.assertNotIn(b"\x00", blob, f"NUL message id was sent: {blob!r}")
        self.assert_mailbox_intact()

    def test_daily_count_does_not_interpolate_raw_dates(self) -> None:
        asyncio.run(
            mailbox.handle_call_tool(
                "count-daily-emails",
                {
                    "start_date": "2024-01-01\r\nA001 STORE 1:* +FLAGS (\\Deleted)\r\n",
                    "end_date": "2024-01-02",
                },
            )
        )
        self.assert_mailbox_intact()
        blob = self.imap.wire()
        self.assertNotIn(b"STORE", blob)


if __name__ == "__main__":
    unittest.main()
