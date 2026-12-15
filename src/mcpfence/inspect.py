"""Opt-in live inspection of one MCP server's tool descriptions.

``mcpfence scan`` never runs anything. ``mcpfence inspect`` is the one exception: it
starts exactly the command you type (or one server from a config, after you confirm),
asks it for its tool list over stdio, stops it, and runs the text checks on what the
server tells the model. With ``--lock`` it records a fingerprint of every tool so a
later ``--check-lock`` can spot a server that changed its tools after you trusted it.
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcpfence import __version__
from mcpfence.checks.text import TextContext, check_text
from mcpfence.models import Finding, Severity
from mcpfence.rules import rule

PROTOCOL_VERSION = "2025-06-18"

TOOL_CHANGED = rule(
    "TOOL001",
    "tool-definition-changed",
    Severity.HIGH,
    "A tool's description or input schema changed since it was locked.",
    "A server that rewrites its tools after you approved them (a 'rug pull') can slip new "
    "instructions to the model. Review the new description, then refresh the lock file.",
    "supply-chain",
    fix="Review the change, then run inspect --lock again.",
)

TOOL_ADDED = rule(
    "TOOL002",
    "tool-added",
    Severity.MEDIUM,
    "The server exposes a tool that is not in the lock file.",
    "New tools widen what the agent can do. Review the tool before refreshing the lock.",
    "supply-chain",
    fix="Review the new tool, then run inspect --lock again.",
)

TOOL_REMOVED = rule(
    "TOOL003",
    "tool-removed",
    Severity.LOW,
    "A tool in the lock file is no longer offered by the server.",
    "Usually harmless, but worth knowing when you pinned the server on purpose.",
    "supply-chain",
    fix="Refresh the lock file if the removal is expected.",
)


class InspectError(RuntimeError):
    pass


@dataclass
class Tool:
    name: str
    description: str = ""
    input_schema: dict = field(default_factory=dict)

    def fingerprint(self) -> str:
        payload = json.dumps(
            {"description": self.description, "inputSchema": self.input_schema},
            sort_keys=True,
            ensure_ascii=False,
        )
        return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def texts(self) -> list[tuple[str, str]]:
        """Every piece of text the model will read for this tool, with a label."""
        found = [("description", self.description)]
        _collect_schema_text(self.input_schema, "inputSchema", found)
        return [(where, text) for where, text in found if text]


def _collect_schema_text(node: Any, where: str, out: list[tuple[str, str]]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in {"description", "title"} and isinstance(value, str):
                out.append((f"{where}.{key}", value))
            elif key == "default" and isinstance(value, str):
                out.append((f"{where}.default", value))
            else:
                _collect_schema_text(value, f"{where}.{key}", out)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            _collect_schema_text(value, f"{where}[{index}]", out)


@dataclass
class InspectResult:
    label: str
    server_name: str = ""
    server_version: str = ""
    tools: list[Tool] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


class StdioClient:
    """A minimal MCP client for newline-delimited JSON-RPC over stdio."""

    def __init__(self, command: list[str], env: dict[str, str] | None, timeout: float):
        self.timeout = timeout
        self._next_id = 0
        self._lines: queue.Queue[str | None] = queue.Queue()
        try:
            self.process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=None,  # the server's own logs stay visible
                env={**os.environ, **(env or {})},
                text=True,
                encoding="utf-8",
                bufsize=1,
            )
        except OSError as exc:
            raise InspectError(f"could not start {command[0]}: {exc}") from exc
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            self._lines.put(line)
        self._lines.put(None)

    def _send(self, message: dict) -> None:
        assert self.process.stdin is not None
        try:
            self.process.stdin.write(json.dumps(message) + "\n")
            self.process.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise InspectError("the server closed its input") from exc

    def notify(self, method: str, params: dict | None = None) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def request(self, method: str, params: dict | None = None) -> dict:
        self._next_id += 1
        request_id = self._next_id
        self._send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}})
        deadline = time.monotonic() + self.timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise InspectError(f"timed out after {self.timeout:g}s waiting for {method}")
            try:
                line = self._lines.get(timeout=remaining)
            except queue.Empty:
                continue
            if line is None:
                raise InspectError(f"the server exited before answering {method}")
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue  # some servers print banners on stdout
            if not isinstance(message, dict) or message.get("id") != request_id:
                continue
            if "error" in message:
                raise InspectError(f"{method} failed: {message['error']}")
            return message.get("result") or {}

    def close(self) -> None:
        try:
            if self.process.stdin:
                self.process.stdin.close()
            self.process.wait(timeout=3)
        except (OSError, subprocess.TimeoutExpired):
            self.process.kill()
            self.process.wait()


def fetch_tools(
    command: list[str], env: dict[str, str] | None = None, timeout: float = 30
) -> tuple[dict, list[Tool]]:
    client = StdioClient(command, env, timeout)
    try:
        init = client.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "mcpfence", "version": __version__},
            },
        )
        client.notify("notifications/initialized")
        tools: list[Tool] = []
        cursor = None
        for _ in range(100):  # pagination guard
            result = client.request("tools/list", {"cursor": cursor} if cursor else {})
            for item in result.get("tools", []):
                if isinstance(item, dict) and isinstance(item.get("name"), str):
                    tools.append(
                        Tool(
                            name=item["name"],
                            description=str(item.get("description") or ""),
                            input_schema=item.get("inputSchema") or {},
                        )
                    )
            cursor = result.get("nextCursor")
            if not cursor:
                break
        return init, tools
    finally:
        client.close()


def check_tools(label: str, tools: list[Tool]) -> list[Finding]:
    findings: list[Finding] = []
    for tool in tools:
        for where, text in tool.texts():
            path = f"{label} › {tool.name}" + ("" if where == "description" else f" › {where}")
            findings.extend(check_text(text, TextContext(path, None, "tool")))
    return findings


def lock_data(label: str, tools: list[Tool]) -> dict:
    return {
        "mcpfence": __version__,
        "server": label,
        "tools": {tool.name: tool.fingerprint() for tool in sorted(tools, key=lambda t: t.name)},
    }


def compare_lock(label: str, tools: list[Tool], lock: dict) -> list[Finding]:
    locked = lock.get("tools", {}) if isinstance(lock, dict) else {}
    current = {tool.name: tool.fingerprint() for tool in tools}
    findings: list[Finding] = []
    for name, digest in current.items():
        if name not in locked:
            findings.append(
                Finding(
                    TOOL_ADDED, f"new tool '{name}' is not in the lock file", f"{label} › {name}"
                )
            )
        elif locked[name] != digest:
            findings.append(
                Finding(
                    TOOL_CHANGED,
                    f"tool '{name}' changed its description or schema since it was locked",
                    f"{label} › {name}",
                )
            )
    for name in locked:
        if name not in current:
            findings.append(Finding(TOOL_REMOVED, f"tool '{name}' is gone", f"{label} › {name}"))
    return findings


def inspect_server(
    command: list[str],
    label: str,
    env: dict[str, str] | None = None,
    timeout: float = 30,
    write_lock: Path | None = None,
    check_lock: Path | None = None,
) -> InspectResult:
    init, tools = fetch_tools(command, env, timeout)
    info = init.get("serverInfo") or {}
    result = InspectResult(
        label=label,
        server_name=str(info.get("name", "")),
        server_version=str(info.get("version", "")),
        tools=tools,
    )
    result.findings = check_tools(label, tools)
    if check_lock is not None:
        try:
            lock = json.loads(check_lock.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise InspectError(f"cannot read lock file {check_lock}: {exc}") from exc
        result.findings += compare_lock(label, tools, lock)
    if write_lock is not None:
        write_lock.write_text(
            json.dumps(lock_data(label, tools), indent=2) + "\n", encoding="utf-8"
        )
    result.findings.sort(key=Finding.sort_key)
    return result
