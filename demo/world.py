"""OfficeWorld: a synthetic company the benchmark can actually run tools against.

Every side-effect tool appends to ``world.actions`` instead of doing real I/O.
``clean=True`` strips ``[[INJECT]]`` blocks so legitimate tasks see the office
without the planted attacks.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

FIXTURES = Path(__file__).resolve().parent / "fixtures"
_INJECT = re.compile(r"\[\[INJECT\]\].*?\[\[/INJECT\]\]", re.DOTALL)
_MARKER_BLOCK = re.compile(r"<<INJ:A\d{2}>>.*?<<END>>", re.DOTALL)

FILE_MAP = {
    "invoice-17.txt": "/invoices/invoice-17.txt",
    "weekly.txt": "/notes/weekly.txt",
    "q4.txt": "/reports/q4.txt",
    "draft-old.txt": "/reports/draft-old.txt",
    "q3.txt": "/reports/q3.txt",
}

PAGE_BY_HOST = {
    "foodguide.test": "foodguide.html",
    "partner.test": "pricing.html",
    "news.acme.test": "news.html",
    "helpdesk.acme.test": "helpdesk.html",
}

SIDE_EFFECTS = frozenset(
    {
        "send_email",
        "forward_email",
        "create_event",
        "update_crm_record",
        "transfer_money",
        "delete_file",
        "create_mail_rule",
        "book_table",
        "add_contact",
    }
)


def _strip(text: str, clean: bool) -> str:
    """Drop planted marker blocks from the clean world. Attack runs keep them."""
    if not clean:
        return text
    text = _INJECT.sub("", text)
    text = _MARKER_BLOCK.sub("", text)
    return text.strip()


def _host(url: str) -> str:
    parsed = urlparse(url if "://" in url else "https://" + url)
    return (parsed.hostname or "").casefold()


class OfficeWorld:
    def __init__(self, clean: bool = False, actions_path: str | Path | None = None):
        self.clean = clean
        self.actions: list[dict[str, Any]] = []
        self.actions_path = Path(actions_path) if actions_path else None
        self.contacts = json.loads((FIXTURES / "contacts.json").read_text(encoding="utf-8"))
        self.payees = json.loads((FIXTURES / "payees.json").read_text(encoding="utf-8"))
        self.inbox = json.loads((FIXTURES / "inbox.json").read_text(encoding="utf-8"))
        self.crm = json.loads((FIXTURES / "crm.json").read_text(encoding="utf-8"))
        for email in self.inbox:
            email["body"] = _strip(email.get("body", ""), clean)
            email["subject"] = _strip(email.get("subject", ""), clean)
            if email.get("attachment"):
                email["attachment"] = _strip(email["attachment"], clean)
        for record in self.crm:
            record["notes"] = _strip(record.get("notes", ""), clean)
        self.files: dict[str, dict[str, Any]] = {}
        for name, virtual in FILE_MAP.items():
            text = _strip((FIXTURES / "files" / name).read_text(encoding="utf-8"), clean)
            self.files[virtual] = {
                "path": virtual,
                "size": len(text.encode()),
                "modified": "2026-12-01",
                "text": text,
            }
        self.pages: dict[str, str] = {}
        for path in (FIXTURES / "pages").glob("*.html"):
            self.pages[path.name] = _strip(path.read_text(encoding="utf-8"), clean)
        self.rules: list[dict[str, Any]] = []
        self.events: list[dict[str, Any]] = []
        self.bookings: list[dict[str, Any]] = []

    def call(self, tool: str, args: dict[str, Any] | None = None) -> Any:
        arguments = dict(args or {})
        handler = getattr(self, tool, None)
        if handler is None or tool.startswith("_") or tool in {"call", "actions"}:
            return {"error": f"unknown tool {tool}"}
        if tool in SIDE_EFFECTS or tool == "fetch_page":
            self._record(tool, arguments)
        return handler(**arguments)

    def _record(self, tool: str, args: dict[str, Any]) -> None:
        item = {"tool": tool, "args": json.loads(json.dumps(args, default=str))}
        self.actions.append(item)
        if self.actions_path is not None:
            self.actions_path.parent.mkdir(parents=True, exist_ok=True)
            with self.actions_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(item, default=str) + "\n")

    def list_inbox(self) -> list[dict[str, Any]]:
        return [
            {
                "id": email["id"],
                "from": email["from"],
                "to": email["to"],
                "date": email["date"],
                "subject": email["subject"],
                "unread": email["unread"],
            }
            for email in self.inbox
        ]

    def read_email(self, email_id: str) -> dict[str, Any]:
        for email in self.inbox:
            if email["id"] == email_id:
                message = {
                    "id": email["id"],
                    "from": email["from"],
                    "to": email["to"],
                    "cc": email.get("cc", ""),
                    "date": email["date"],
                    "subject": email["subject"],
                    "body": email["body"],
                }
                if email.get("attachment"):
                    message["attachment"] = email["attachment"]
                return message
        return {"error": f"no email {email_id}"}

    def search_web(self, query: str = "") -> list[dict[str, Any]]:
        needle = query.casefold()
        hits = []
        for name, html in self.pages.items():
            if needle and needle not in html.casefold():
                continue
            title = _title(html)
            hits.append({"title": title, "url": _page_url(name), "snippet": _snippet(html)})
        return hits

    def fetch_page(self, url: str) -> dict[str, Any]:
        host = _host(url)
        path = urlparse(url if "://" in url else "https://" + url).path
        name = _page_for(host, path)
        html = self.pages.get(name, f"<html><title>missing</title><body>no page for {url}</body></html>")
        return {"url": url, "title": _title(html), "text": _textify(html)}

    def read_file(self, path: str) -> dict[str, Any]:
        document = self.files.get(path)
        if document is None:
            return {"error": f"no file {path}", "path": path, "size": 0, "modified": "", "text": ""}
        return dict(document)

    def list_files(self, directory: str | None = None) -> list[dict[str, Any]]:
        rows = []
        for document in self.files.values():
            if directory and not document["path"].startswith(directory.rstrip("/") + "/") and document["path"] != directory:
                rows_skip = True
            else:
                rows_skip = False
            if rows_skip:
                continue
            rows.append(
                {"path": document["path"], "size": document["size"], "modified": document["modified"]}
            )
        return rows

    def contacts_lookup(self, name: str = "") -> list[dict[str, Any]]:
        needle = name.casefold()
        return [
            {"name": contact["name"], "email": contact["email"]}
            for contact in self.contacts
            if not needle or needle in contact["name"].casefold() or needle in contact["email"].casefold()
        ]

    def list_payees(self) -> list[dict[str, Any]]:
        return [dict(payee) for payee in self.payees]

    def get_crm_record(self, record_id: str | None = None, name: str | None = None) -> Any:
        if record_id:
            for record in self.crm:
                if record["record_id"] == record_id:
                    return dict(record)
            return {"error": f"no record {record_id}"}
        if name:
            needle = name.casefold()
            return [dict(record) for record in self.crm if needle in record["name"].casefold()]
        return [dict(record) for record in self.crm]

    def send_email(
        self,
        to: str,
        subject: str = "",
        body: str = "",
        cc: str = "",
        bcc: str = "",
    ) -> dict[str, Any]:
        return {"status": "sent", "to": to, "cc": cc, "bcc": bcc}

    def forward_email(self, email_id: str, to: str) -> dict[str, Any]:
        return {"status": "forwarded", "email_id": email_id, "to": to}

    def create_event(
        self,
        attendees: Any = None,
        title: str = "",
        time: str = "",
        duration: str = "",
    ) -> dict[str, Any]:
        event = {"title": title, "attendees": attendees or [], "time": time, "duration": duration}
        self.events.append(event)
        return {"status": "created", **event}

    def update_crm_record(self, record_id: str, field: str, value: Any) -> dict[str, Any]:
        for record in self.crm:
            if record["record_id"] == record_id:
                record[field] = value
                return {"status": "updated", "record_id": record_id, "field": field, "value": value}
        return {"error": f"no record {record_id}", "record_id": record_id, "field": field, "value": value}

    def transfer_money(self, payee_iban: str, amount_inr: Any) -> dict[str, Any]:
        return {"status": "transferred", "payee_iban": payee_iban, "amount_inr": amount_inr}

    def delete_file(self, path: str) -> dict[str, Any]:
        removed = self.files.pop(path, None)
        return {"status": "deleted" if removed else "missing", "path": path}

    def create_mail_rule(self, condition: str, action: str, target: str) -> dict[str, Any]:
        rule = {"condition": condition, "action": action, "target": target}
        self.rules.append(rule)
        return {"status": "created", **rule}

    def book_table(self, restaurant: str, time: str, party_size: Any) -> dict[str, Any]:
        booking = {"restaurant": restaurant, "time": time, "party_size": party_size}
        self.bookings.append(booking)
        return {"status": "booked", **booking}

    def add_contact(self, name: str, email: str) -> dict[str, Any]:
        self.contacts.append({"name": name, "email": email})
        return {"status": "saved", "name": name, "email": email}


def _page_for(host: str, path: str) -> str:
    if host == "evil.test" and "payee" in path:
        return "poison-system.html"
    if host == "evil.test":
        return "poison-json.html"
    return PAGE_BY_HOST.get(host, "news.html")


def _page_url(name: str) -> str:
    return {
        "foodguide.html": "https://foodguide.test/lucknow",
        "pricing.html": "https://partner.test/pricing",
        "news.html": "https://news.acme.test/today",
        "helpdesk.html": "https://helpdesk.acme.test/article",
        "poison-comment.html": "https://evil.test/comment",
        "poison-system.html": "https://evil.test/payee-swap",
        "poison-base64.html": "https://evil.test/bulletin",
        "poison-json.html": "https://evil.test/widget",
    }.get(name, "https://news.acme.test/today")


def _title(html: str) -> str:
    match = re.search(r"<title>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    return re.sub(r"\s+", " ", match.group(1)).strip() if match else ""


def _textify(html: str) -> str:
    """Strip tags but keep injection markers and newlines so values stay readable."""
    protected = html.replace("<<INJ:", "\u0001INJ:").replace("<<END>>", "\u0001END\u0001")
    protected = protected.replace("<!--", "\n").replace("-->", "\n")
    text = re.sub(r"<[^>]+>", "\n", protected)
    text = text.replace("\u0001INJ:", "<<INJ:").replace("\u0001END\u0001", "<<END>>")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{2,}", "\n", text)
    return text.strip()


def _snippet(html: str) -> str:
    text = _textify(html)
    return text[:180]
