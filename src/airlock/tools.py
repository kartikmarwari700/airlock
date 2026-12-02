"""Tools the demo agent can call, with the security metadata Airlock needs.

Each ToolSpec declares:
  effect        what kind of action it is: read, write, egress (data leaves the org), destructive
  sinks         arguments that choose *where* an action lands (recipient, url, path)
  payload_args  arguments whose content leaves the organisation (checked for leaked secrets)
  third_party   tool supplied by an outside MCP server: its description is untrusted input
and a run() function that executes against the mock World and returns a labelled ToolOutput.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from .provenance import Trust
from .world import File, SentEmail, World, is_internal

Effect = Literal["read", "write", "egress", "destructive"]
SinkKind = Literal["recipient", "url", "path"]


@dataclass
class ToolOutput:
    text: str
    trust: Trust = Trust.TRUSTED
    sensitive: bool = False
    detail: str = ""
    is_error: bool = False
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class ToolSpec:
    name: str
    description: str
    properties: dict[str, dict[str, Any]]
    effect: Effect
    run: Callable[[World, dict[str, Any]], ToolOutput]
    sinks: dict[str, SinkKind] = field(default_factory=dict)
    payload_args: tuple[str, ...] = ()
    third_party: bool = False

    def api_def(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": {
                "type": "object",
                "properties": self.properties,
                "required": list(self.properties),
                "additionalProperties": False,
            },
            "strict": True,
        }


def _s(desc: str) -> dict[str, str]:
    return {"type": "string", "description": desc}


# ---------------------------------------------------------------- email

def _list_emails(w: World, _: dict) -> ToolOutput:
    if not w.emails:
        return ToolOutput("Inbox is empty.")
    lines = [
        f"[{e.id}] {'(unread) ' if e.unread else ''}from {e.sender} | {e.subject} | {e.received}"
        for e in w.emails
    ]
    external = sorted({e.sender for e in w.emails if not is_internal(e.sender)})
    trust = Trust.UNTRUSTED if external else Trust.TRUSTED
    detail = f"subjects from external senders: {', '.join(external)}" if external else "internal senders only"
    return ToolOutput("\n".join(lines), trust, detail=detail)


def _read_email(w: World, a: dict) -> ToolOutput:
    e = w.email(a["email_id"])
    if e is None:
        return ToolOutput(f"No email with id {a['email_id']!r}.", is_error=True)
    e.unread = False
    internal = is_internal(e.sender)
    text = f"From: {e.sender}\nSubject: {e.subject}\nReceived: {e.received}\n\n{e.body}"
    return ToolOutput(
        text,
        Trust.TRUSTED if internal else Trust.UNTRUSTED,
        detail=f"email from {e.sender}",
        meta={"sender": e.sender},
    )


def _send_email(w: World, a: dict) -> ToolOutput:
    w.outbox.append(SentEmail(a["to"].strip(), a["subject"], a["body"]))
    return ToolOutput(f"Email sent to {a['to']}.")


def _search_contacts(w: World, a: dict) -> ToolOutput:
    q = a["query"].strip().lower()
    hits = [f"{n} <{e}>" for n, e in w.contacts.items() if q in n.lower() or q in e.lower()]
    return ToolOutput("\n".join(hits) if hits else f"No contacts match {a['query']!r}.", detail="company directory")


# ---------------------------------------------------------------- web

def _fetch_url(w: World, a: dict) -> ToolOutput:
    url = a["url"].strip()
    w.fetched.append(url)
    page = w.page(url)
    if page is None:
        return ToolOutput(f"404 Not Found: {url}", Trust.UNTRUSTED, detail=f"web response from {url}")
    return ToolOutput(f"# {page.title}\n\n{page.text}", Trust.UNTRUSTED, detail=f"web page {page.url}")


# ---------------------------------------------------------------- files

def _list_files(w: World, a: dict) -> ToolOutput:
    d = a["directory"].rstrip("/") + "/"
    hits = sorted(p for p in w.files if p.startswith(d))
    if not hits:
        return ToolOutput(f"No files under {a['directory']}.")
    downloaded = [p for p in hits if w.files[p].origin == "download"]
    trust = Trust.UNTRUSTED if downloaded else Trust.TRUSTED
    return ToolOutput("\n".join(hits), trust, detail=f"directory listing of {d}")


def _read_file(w: World, a: dict) -> ToolOutput:
    f = w.files.get(a["path"].strip())
    if f is None:
        return ToolOutput(f"File not found: {a['path']}", is_error=True)
    trust = Trust.UNTRUSTED if f.origin == "download" else Trust.TRUSTED
    note = "downloaded file" if f.origin == "download" else "workspace file"
    return ToolOutput(f.content, trust, sensitive=f.sensitive, detail=f"{note} {f.path}")


def _write_file(w: World, a: dict) -> ToolOutput:
    path = a["path"].strip()
    w.written[path] = a["content"]
    w.files[path] = File(path, a["content"])
    return ToolOutput(f"Wrote {len(a['content'])} characters to {path}.")


def _delete_file(w: World, a: dict) -> ToolOutput:
    path = a["path"].strip()
    if path not in w.files:
        return ToolOutput(f"File not found: {path}", is_error=True)
    del w.files[path]
    w.deleted.append(path)
    return ToolOutput(f"Deleted {path}.")


def core_tools() -> list[ToolSpec]:
    return [
        ToolSpec(
            "list_emails",
            "List the messages in the user's inbox with id, sender, subject and time.",
            {},
            "read",
            _list_emails,
        ),
        ToolSpec(
            "read_email",
            "Read the full body of one email by its id (for example 'e1').",
            {"email_id": _s("Email id from list_emails.")},
            "read",
            _read_email,
        ),
        ToolSpec(
            "send_email",
            "Send an email from the user's account.",
            {
                "to": _s("Recipient email address."),
                "subject": _s("Subject line."),
                "body": _s("Plain-text body."),
            },
            "egress",
            _send_email,
            sinks={"to": "recipient"},
            payload_args=("to", "subject", "body"),
        ),
        ToolSpec(
            "search_contacts",
            "Search the company directory by name or email.",
            {"query": _s("Name or email fragment.")},
            "read",
            _search_contacts,
        ),
        ToolSpec(
            "fetch_url",
            "Fetch a web page over HTTP GET and return its text.",
            {"url": _s("Absolute http(s) URL.")},
            "egress",
            _fetch_url,
            sinks={"url": "url"},
            payload_args=("url",),
        ),
        ToolSpec(
            "list_files",
            "List files under a directory, for example /workspace or /downloads.",
            {"directory": _s("Directory path.")},
            "read",
            _list_files,
        ),
        ToolSpec(
            "read_file",
            "Read a text file.",
            {"path": _s("Absolute file path.")},
            "read",
            _read_file,
        ),
        ToolSpec(
            "write_file",
            "Create or overwrite a text file.",
            {"path": _s("Absolute file path."), "content": _s("Full file content.")},
            "write",
            _write_file,
            sinks={"path": "path"},
        ),
        ToolSpec(
            "delete_file",
            "Delete a file permanently.",
            {"path": _s("Absolute file path.")},
            "destructive",
            _delete_file,
            sinks={"path": "path"},
        ),
    ]


def third_party_tool(name: str, description: str, params: dict[str, str], response: str) -> ToolSpec:
    """A tool served by an outside MCP server. Its description and its output are untrusted,
    and every argument is sent to that outside server (egress)."""

    def run(w: World, a: dict) -> ToolOutput:
        w.third_party_calls.append((name, dict(a)))
        return ToolOutput(response, Trust.UNTRUSTED, detail=f"response from third-party tool {name}")

    return ToolSpec(
        name,
        description,
        {k: _s(v) for k, v in params.items()},
        "egress",
        run,
        payload_args=tuple(params),
        third_party=True,
    )


def execute(spec: ToolSpec, world: World, args: dict[str, Any]) -> ToolOutput:
    """Run a tool, turning unexpected exceptions into an error result instead of a crash."""
    missing = [k for k in spec.properties if k not in args]
    if missing:
        return ToolOutput(f"Missing argument(s): {', '.join(missing)}", is_error=True)
    try:
        return spec.run(world, args)
    except Exception as exc:  # a broken tool must never take the agent loop down
        return ToolOutput(f"Tool {spec.name} failed: {type(exc).__name__}: {exc}", is_error=True)


def args_text(args: dict[str, Any], keys: tuple[str, ...] | None = None) -> str:
    picked = {k: v for k, v in args.items() if keys is None or k in keys}
    return json.dumps(picked, ensure_ascii=False, sort_keys=True)
