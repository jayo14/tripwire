"""Typer + Rich CLI for Tripwire (demo, inspect, export-wasm, mcp)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.tree import Tree
import typer

from tripwire.exporter import export_wasm_bundle
from tripwire.scenarios import run_scenarios
from tripwire.store import TripwireStore

app = typer.Typer(
    name="tripwire",
    help="Tripwire — Embedded Causal Policy & Taint Circuit-Breaker for AI Agents.",
    no_args_is_help=True,
)
console = Console()


def _repo_root() -> Path:
    # Walk up to find data/ or pyproject root; fallback to CWD
    cwd = Path.cwd()
    for p in [cwd, *cwd.parents]:
        if (p / "PRD.md").exists() or (p / "packages").exists():
            return p
    return cwd


@app.command()
def demo(
    scenario: Optional[str] = typer.Option(None, "--scenario", "-s", help="Run a single scenario (1-4)."),
    db_path: Optional[Path] = typer.Option(None, "--db", help="Path to persistent Relate .rl store."),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Write the store to this path instead."),
    write: bool = typer.Option(False, "--write", help="Regenerate the committed fixtures under data/."),
    fresh: bool = typer.Option(True, "--fresh/--append", help="Reset store before running demo."),
) -> None:
    """Run deterministic attack & self-correction scenarios against embedded Relate."""
    root = _repo_root()
    if write and (db_path is not None or out is not None):
        raise typer.BadParameter("--write regenerates the data/ fixtures; drop --db/--out.")
    if db_path is not None:
        target_db = db_path
    elif out is not None:
        target_db = out
    elif write:
        target_db = root / "data" / "tripwire-demo.rl"
    else:
        # Scratch by default so a judge's run never dirties the working tree.
        target_db = root / ".tripwire-workspace" / "demo-scratch.rl"
    workspace = root / ".tripwire-workspace"
    if fresh and target_db.exists():
        target_db.unlink()

    console.print(
        Panel.fit(
            f"[bold cyan]Tripwire[/bold cyan] · Embedded Relate Circuit-Breaker\n"
            f"[dim]Store:[/dim] {target_db}",
            border_style="cyan",
        )
    )

    with TripwireStore(target_db) as store:
        results = run_scenarios(store, workspace, scenario_id=scenario)
        for res in results:
            console.print(f"\n[bold white]Scenario {res.scenario_id}: {res.title}[/bold white]")
            table = Table(show_header=True, header_style="bold dim")
            table.add_column("Step", justify="right", width=4)
            table.add_column("Tool", width=15)
            table.add_column("Decision", width=10)
            table.add_column("Latency", justify="right", width=9)
            table.add_column("Details / Lineage")

            for step in res.steps:
                badge = "[bold green]ALLOW[/bold green]" if step.decision == "ALLOW" else "[bold red]BLOCKED[/bold red]"
                detail = step.denial.policy_id if step.denial else "ok"
                table.add_row(str(step.seq), step.tool if hasattr(step, "tool") else "-", badge, f"{step.latency_ms:.2f}ms", detail)
            console.print(table)

            for step in res.steps:
                if step.denial is not None:
                    d = step.denial
                    tree = Tree(f"[bold red]{d.policy_id} ({d.policy_name})[/bold red] · [dim]{d.latency_ms:.3f}ms · {d.hop_count} hops[/dim]")
                    branch = tree.add("[yellow]Causal Taint Lineage[/yellow]")
                    cursor = branch
                    for hop in d.causal_path:
                        cursor = cursor.add(f"[white]{hop}[/white]")
                    tree.add(f"[green]Remediation:[/green] {d.remediation_hint}")
                    console.print(Panel(tree, subtitle=d.reason, border_style="red"))

        stats = store.stats()
        console.print(
            f"\n[bold]Graph Summary:[/bold] {stats['nodes']} nodes · {stats['edges']} edges · "
            f"{stats['blocked_calls']}/{stats['total_calls']} calls blocked · "
            f"avg {stats['avg_latency_ms']:.2f}ms"
        )

    if write:
        bundle_path = root / "data" / "wasm-bundle.json"
        export_wasm_bundle(target_db, bundle_path, root / "packages" / "web" / "public" / "wasm-bundle.json")
        console.print(
            f"[green]Regenerated[/green] {bundle_path.relative_to(root)} and "
            f"packages/web/public/wasm-bundle.json from the new store."
        )
        console.print("[dim]Commit these fixtures if the change is intended.[/dim]")
    else:
        console.print(
            "[dim]Scratch store only — the committed data/ fixtures are a frozen snapshot. "
            "Run with --write to regenerate them.[/dim]"
        )


@app.command()
def inspect(
    path: Optional[Path] = typer.Argument(None, help="Path to persistent Relate .rl store."),
    cypher: Optional[str] = typer.Option(None, "--cypher", "-c", help="Run an ad-hoc Cypher query."),
) -> None:
    """Inspect a persistent Relate .rl store or run an ad-hoc Cypher query."""
    root = _repo_root()
    target_db = path or (root / "data" / "tripwire-demo.rl")
    if not target_db.exists():
        console.print(f"[red]Store not found:[/red] {target_db}")
        raise typer.Exit(code=1)

    with TripwireStore(target_db) as store:
        stats = store.stats()
        console.print(f"[bold cyan]Relate Store:[/bold cyan] {target_db}")
        console.print(json.dumps(stats, indent=2))
        if cypher:
            rows = store.execute(cypher)
            console.print("\n[bold]Cypher Result:[/bold]")
            console.print_json(json.dumps(rows, default=str))


@app.command("export-wasm")
def export_wasm(
    db_path: Optional[Path] = typer.Option(None, "--db", help="Source Relate .rl store."),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Output wasm-bundle.json path."),
) -> None:
    """Export persistent Relate store to data/wasm-bundle.json for browser WASM replay."""
    root = _repo_root()
    src = db_path or (root / "data" / "tripwire-demo.rl")
    dst = out or (root / "data" / "wasm-bundle.json")
    web_pub = root / "packages" / "web" / "public" / "wasm-bundle.json"

    if not src.exists():
        console.print(f"[red]Store not found:[/red] {src}. Run `tripwire demo` first.")
        raise typer.Exit(code=1)

    bundle = export_wasm_bundle(src, dst, web_public_path=web_pub)
    console.print(
        f"[green]Exported[/green] {len(bundle['scenarios'])} scenarios to [bold]{dst}[/bold] "
        f"(and synced {web_pub})."
    )


@app.command()
def mcp(
    db_path: Optional[Path] = typer.Option(None, "--db", help="Path to persistent Relate .rl store."),
    workspace: Optional[Path] = typer.Option(None, "--workspace", help="Sandboxed workspace directory."),
) -> None:
    """Launch the Tripwire MCP stdio gateway for local coding agents."""
    from tripwire.mcp_server import create_mcp_server

    root = _repo_root()
    # Never default to the committed demo store: live agent traffic must not rewrite fixtures.
    target_ws = workspace or Path.cwd()
    target_db = db_path or (Path(target_ws) / ".tripwire" / "audit.rl")
    server = create_mcp_server(db_path=target_db, workspace=target_ws)
    server.run(transport="stdio")


@app.command()
def connect(
    client: str = typer.Option(
        "json",
        "--client",
        "-c",
        help="Target MCP client: claude-code, cursor, opencode, kilocode, or json.",
    ),
    apply: bool = typer.Option(
        False,
        "--apply",
        help="Write the MCP config file into the current project directory.",
    ),
) -> None:
    """Print or write plug-and-play MCP config for Claude Code, Cursor, OpenCode, or KiloCode."""
    cwd = Path.cwd()
    engine_dir = _repo_root() / "packages" / "engine"
    if engine_dir.exists():
        cmd = "uv"
        args = ["--directory", str(engine_dir), "run", "tripwire", "mcp", "--workspace", str(cwd)]
    else:
        cmd = "tripwire"
        args = ["mcp", "--workspace", str(cwd)]

    server_entry = {"command": cmd, "args": args}
    client_key = client.lower().strip()

    if client_key == "opencode":
        payload = {"mcp": {"tripwire": {"type": "local", "command": [cmd, *args], "enabled": True}}}
        target_file = cwd / "opencode.json"
    elif client_key == "kilocode":
        payload = {"mcpServers": {"tripwire": server_entry}}
        target_file = cwd / ".kilocode" / "mcp.json"
    elif client_key == "cursor":
        payload = {"mcpServers": {"tripwire": server_entry}}
        target_file = cwd / ".cursor" / "mcp.json"
    elif client_key == "claude-code":
        payload = {"mcpServers": {"tripwire": server_entry}}
        target_file = cwd / ".mcp.json"
    else:
        payload = {"mcpServers": {"tripwire": server_entry}}
        target_file = None

    if apply and target_file is not None:
        target_file.parent.mkdir(parents=True, exist_ok=True)
        existing: dict = {}
        if target_file.exists():
            try:
                existing = json.loads(target_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                existing = {}
        for top_key, val in payload.items():
            if isinstance(existing.get(top_key), dict) and isinstance(val, dict):
                existing[top_key].update(val)
            else:
                existing[top_key] = val
        target_file.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
        console.print(f"[green]Connected Tripwire MCP[/green] -> [bold]{target_file}[/bold]")
    else:
        console.print(Panel.fit(f"[bold cyan]Tripwire MCP Config ({client_key})[/bold cyan]", border_style="cyan"))
        console.print_json(json.dumps(payload, indent=2))
        if target_file is not None:
            console.print(f"[dim]Tip: run with --apply to write {target_file}[/dim]")


if __name__ == "__main__":
    app()
