#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "textual>=0.80",
#   "httpx>=0.27",
# ]
# ///
"""Interactive terminal UI for the Ifrit replicated/partitioned DHT example.

Usage:
    uv run examples/dht/dht_tui.py
    uv run examples/dht/dht_tui.py --nodes dht-1=http://localhost:8081,dht-2=http://localhost:8082

Vibecoded with Google gemini 4 neon
"""

from __future__ import annotations

import argparse
import base64
import time
from urllib.parse import urlparse, urlunparse

import httpx
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    RichLog,
    Select,
)

DEFAULT_NODES = (
    "dht-1=http://127.0.0.1:8081,"
    "dht-2=http://127.0.0.1:8082,"
    "dht-3=http://127.0.0.1:8083,"
    "dht-4=http://127.0.0.1:8084"
)


def parse_nodes(spec: str) -> list[tuple[str, str]]:
    nodes: list[tuple[str, str]] = []
    for idx, raw in enumerate(spec.split(","), start=1):
        entry = raw.strip()
        if not entry:
            continue
        if "=" in entry:
            name, url = entry.split("=", 1)
            nodes.append((name.strip(), url.strip().rstrip("/")))
        else:
            nodes.append((f"node-{idx}", entry.rstrip("/")))
    if not nodes:
        raise ValueError("at least one node must be configured")
    return nodes


def decode_value(b64_val: str) -> str:
    try:
        raw = base64.b64decode(b64_val)
    except Exception:
        return f"<invalid b64: {b64_val}>"
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return f"0x{raw.hex()}"


class DHTApp(App[None]):
    TITLE = "Ifrit DHT TUI"
    CSS = """
    Screen {
        layout: vertical;
        padding: 1 2;
    }
    #controls {
        height: auto;
        border: round $accent;
        padding: 1 2;
        margin-bottom: 1;
    }
    .row {
        height: auto;
        margin-bottom: 1;
        align-vertical: middle;
    }
    .row Label {
        width: 10;
        content-align: right middle;
        padding-right: 1;
    }
    #node-select {
        width: 1fr;
    }
    #key-input, #value-input {
        width: 1fr;
    }
    #buttons {
        height: auto;
        margin-top: 0;
    }
    #buttons Button {
        margin-right: 1;
    }
    #results-box {
        height: 1fr;
        border: round $primary;
        margin-bottom: 1;
    }
    #log-box {
        height: 12;
        border: round $surface-lighten-2;
    }
    """

    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("ctrl+l", "clear_log", "Clear Log"),
    ]

    def __init__(self, nodes: list[tuple[str, str]], service_id: str) -> None:
        super().__init__()
        self.nodes = nodes
        self.node_map = dict(nodes)
        self.service_id = service_id
        self.client = httpx.AsyncClient(timeout=5.0, follow_redirects=False)

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Vertical(id="controls"):
            with Horizontal(classes="row"):
                yield Label("Node:")
                yield Select(
                    [(f"{name} ({url})", name) for name, url in self.nodes],
                    value=self.nodes[0][0],
                    allow_blank=False,
                    id="node-select",
                )
            with Horizontal(classes="row"):
                yield Label("Key:")
                yield Input(placeholder="e.g. hello", id="key-input")
            with Horizontal(classes="row"):
                yield Label("Value:")
                yield Input(placeholder="plain text (auto base64-encoded)", id="value-input")
            with Horizontal(id="buttons"):
                yield Button("PUT Item", variant="primary", id="put-btn")
                yield Button("GET Key", variant="success", id="get-btn")
                yield Button("GET All Nodes", variant="default", id="get-all-btn")
        table = DataTable(id="results-box")
        table.border_title = "Items"
        yield table
        log = RichLog(id="log-box", highlight=True, markup=True)
        log.border_title = "Activity Log"
        yield log
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#results-box", DataTable)
        table.add_columns("Node", "Route", "Key", "Value", "Base64")
        log = self.query_one("#log-box", RichLog)
        log.write(f"[bold green]Ready.[/bold green] Service ID: [cyan]{self.service_id}[/cyan]")
        for name, url in self.nodes:
            log.write(f"  • [bold]{name}[/bold] → {url}")

    async def on_unmount(self) -> None:
        await self.client.aclose()

    def action_clear_log(self) -> None:
        self.query_one("#log-box", RichLog).clear()

    def _selected_node(self) -> tuple[str, str]:
        name = str(self.query_one("#node-select", Select).value)
        return name, self.node_map[name]

    def _rewrite_redirect(self, location: str) -> tuple[str, str]:
        """Rewrite container hostnames (e.g. http://dht-2:8080/...) to the host-mapped URL."""
        parsed = urlparse(location)
        host = parsed.hostname or ""
        if host in self.node_map:
            mapped = urlparse(self.node_map[host])
            rewritten = urlunparse(
                (mapped.scheme, mapped.netloc, parsed.path, parsed.params, parsed.query, parsed.fragment)
            )
            return host, rewritten
        return parsed.netloc, location

    async def _send_with_redirects(
        self, method: str, node_name: str, url: str, json_body: dict | None = None
    ) -> tuple[str, httpx.Response, list[tuple[str, int, str, str]]]:
        hops: list[tuple[str, int, str, str]] = []
        current_name = node_name
        current_url = url
        for _ in range(5):
            resp = await self.client.request(method, current_url, json=json_body)
            if resp.status_code in (307, 308) and "location" in resp.headers:
                loc = resp.headers["location"]
                next_name, next_url = self._rewrite_redirect(loc)
                hops.append((current_name, resp.status_code, next_name, loc))
                current_name = next_name
                current_url = next_url
                continue
            return current_name, resp, hops
        raise RuntimeError("too many redirects")

    @staticmethod
    def _format_route(served_by: str, hops: list[tuple[str, int, str, str]]) -> str:
        if not hops:
            return served_by
        parts = [f"{src} -({code})-> " for src, code, _, _ in hops]
        return "".join(parts) + served_by

    @staticmethod
    def _redirect_badge(hops: list[tuple[str, int, str, str]]) -> str:
        if not hops:
            return " [dim](direct)[/dim]"
        unit = "hop" if len(hops) == 1 else "hops"
        return f" [bold cyan]↪ REDIRECT ({len(hops)} {unit})[/bold cyan]"

    @on(Button.Pressed, "#put-btn")
    @on(Input.Submitted, "#value-input")
    def handle_put(self) -> None:
        key = self.query_one("#key-input", Input).value.strip()
        val = self.query_one("#value-input", Input).value
        if not key:
            self.query_one("#log-box", RichLog).write("[yellow]Enter a key first.[/yellow]")
            return
        node_name, base_url = self._selected_node()
        self._do_put(node_name, base_url, key, val)

    @work(exclusive=True)
    async def _do_put(self, node_name: str, base_url: str, key: str, value: str) -> None:
        log = self.query_one("#log-box", RichLog)
        url = f"{base_url}/{self.service_id}/items"
        payload = {"Key": key, "Value": base64.b64encode(value.encode("utf-8")).decode("ascii")}
        t0 = time.perf_counter()
        try:
            served_by, resp, hops = await self._send_with_redirects("PUT", node_name, url, json_body=payload)
            ms = (time.perf_counter() - t0) * 1000
            route = self._format_route(served_by, hops)
            badge = self._redirect_badge(hops)
            color = "green" if resp.status_code in (200, 201) else "red"
            err_suffix = f" — {resp.text.strip()}" if resp.status_code not in (200, 201) and resp.text else ""
            log.write(
                f"[{color}]PUT {key!r} [{route}]: {resp.status_code} ({ms:.1f}ms){err_suffix}[/{color}]{badge}"
            )
        except Exception as exc:
            log.write(f"[red]PUT {key!r} → {node_name} ({url}) failed: {exc}[/red]")

    @on(Button.Pressed, "#get-btn")
    @on(Input.Submitted, "#key-input")
    def handle_get(self) -> None:
        key = self.query_one("#key-input", Input).value.strip()
        if not key:
            self.query_one("#log-box", RichLog).write("[yellow]Enter a key first.[/yellow]")
            return
        node_name, base_url = self._selected_node()
        self._do_get([(node_name, base_url)], key)

    @on(Button.Pressed, "#get-all-btn")
    def handle_get_all(self) -> None:
        key = self.query_one("#key-input", Input).value.strip()
        if not key:
            self.query_one("#log-box", RichLog).write("[yellow]Enter a key first.[/yellow]")
            return
        self._do_get(list(self.nodes), key)

    @work(exclusive=True)
    async def _do_get(self, targets: list[tuple[str, str]], key: str) -> None:
        log = self.query_one("#log-box", RichLog)
        table = self.query_one("#results-box", DataTable)
        table.clear()

        for node_name, base_url in targets:
            url = f"{base_url}/{self.service_id}/items?q={key}"
            t0 = time.perf_counter()
            try:
                served_by, resp, hops = await self._send_with_redirects("GET", node_name, url)
                ms = (time.perf_counter() - t0) * 1000
                route_label = self._format_route(served_by, hops)
                badge = self._redirect_badge(hops)
                if resp.status_code == 200:
                    items = resp.json()
                    log.write(
                        f"[green]GET {key!r} [{route_label}]: 200 OK ({len(items)} item(s), {ms:.1f}ms)[/green]{badge}"
                    )
                    for item in items:
                        b64_val = item.get("Value", "")
                        table.add_row(served_by, route_label, item.get("Key", ""), decode_value(b64_val), b64_val)
                elif resp.status_code == 404:
                    log.write(f"[yellow]GET {key!r} [{route_label}]: 404 Not Found ({ms:.1f}ms)[/yellow]{badge}")
                else:
                    log.write(
                        f"[red]GET {key!r} [{route_label}]: {resp.status_code} ({ms:.1f}ms) {resp.text.strip()}[/red]{badge}"
                    )
            except Exception as exc:
                log.write(f"[red]GET {key!r} → {node_name} ({url}) failed: {exc}[/red]")


def main() -> None:
    parser = argparse.ArgumentParser(description="Terminal UI for the Ifrit DHT example")
    parser.add_argument(
        "--nodes",
        default=DEFAULT_NODES,
        help=f"Comma-separated name=url list (default: {DEFAULT_NODES})",
    )
    parser.add_argument(
        "--service-id",
        default="dht",
        help="Fireflies service ID (default: dht)",
    )
    args = parser.parse_args()
    app = DHTApp(parse_nodes(args.nodes), args.service_id)
    app.run()


if __name__ == "__main__":
    main()
