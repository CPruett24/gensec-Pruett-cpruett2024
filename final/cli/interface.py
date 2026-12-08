"""Command-line interface and interactive menu for SentinelAI."""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Callable, Sequence
import sys

from agent.config import AgentConfigError
from cli.commands import CLIError, SentinelRuntime, run_fixture, run_public_ip
from cli.rendering import (
    render_capabilities,
    render_fixtures,
    render_menu,
    render_result,
    render_skills_and_tools,
    render_startup,
)
from intelligence.validation import InvalidPublicIP, validate_public_ip
from skills.loader import SkillLoadError, discover_skills


InputFunction = Callable[[str], str]
OutputFunction = Callable[[str], None]


def build_parser() -> argparse.ArgumentParser:
    """Build the small standard-library command interface."""
    parser = argparse.ArgumentParser(
        prog="app.py",
        description="SentinelAI bounded defensive authentication investigation assistant.",
    )
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--fixture", help="approved synthetic fixture logical name")
    scope.add_argument("--ip", help="one explicitly authorized public IPv4 or IPv6 address")
    parser.add_argument("--mode", choices=("deterministic", "ai"), default="deterministic")
    parser.add_argument("--allow-groq", action="store_true", help="authorize normalized investigation data for Groq")
    parser.add_argument(
        "--allow-intelligence",
        action="store_true",
        help="authorize eligible public IP disclosure to the configured intelligence providers",
    )
    parser.add_argument("--threshold", type=int, default=3, help="failure threshold for fixture mode (2-100)")
    parser.add_argument(
        "--window-minutes", type=int, default=15, help="failure window for fixture mode (1-120)"
    )
    parser.add_argument("--request", default="", help="bounded investigation request (not a credential argument)")
    parser.add_argument("--list-fixtures", action="store_true", help="list approved fixture names")
    parser.add_argument("--skills-tools", action="store_true", help="list runtime skills and approved MCP tools")
    parser.add_argument("--capabilities", action="store_true", help="show capabilities and limitations")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    input_fn: InputFunction | None = None,
    output_fn: OutputFunction | None = None,
) -> int:
    """Run the application and return a process exit code."""
    reader = input_fn or input
    writer = output_fn or print
    try:
        return asyncio.run(_run_application(list(argv) if argv is not None else sys.argv[1:], reader, writer))
    except KeyboardInterrupt:
        writer("SentinelAI interrupted safely; no automated remediation was performed.")
        return 130


async def _run_application(argv: list[str], reader: InputFunction, writer: OutputFunction) -> int:
    """Start configuration and dispatch either one command or the menu."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if _has_invalid_argument_combination(args, writer):
        return 2
    try:
        runtime = SentinelRuntime.from_environment()
        skills = discover_skills()
    except (AgentConfigError, SkillLoadError, ValueError):
        writer("SentinelAI configuration or skill loading failed; deterministic operation is unavailable.")
        return 2
    tools, mcp_error = await runtime.verify_mcp()
    writer(
        render_startup(
            groq_status=runtime.groq_status,
            intelligence_status=runtime.intelligence_status,
            skills=skills,
            tools=tools,
            mcp_error=mcp_error,
        )
    )
    try:
        if args.list_fixtures:
            return await _list_fixtures(runtime, writer)
        if args.skills_tools:
            writer(render_skills_and_tools(skills, tools))
            return 0
        if args.capabilities:
            writer(render_capabilities())
            return 0
        if args.fixture or args.ip:
            return await _run_noninteractive(runtime, args, writer)
        return await _interactive_loop(runtime, skills, tools, reader, writer)
    finally:
        await runtime.close()


async def _run_noninteractive(runtime: SentinelRuntime, args: argparse.Namespace, writer: OutputFunction) -> int:
    """Run one reproducible command and render its bounded result."""
    if args.mode == "ai" and not args.allow_groq:
        writer("Error: --mode ai requires explicit --allow-groq authorization.")
        return 2
    if args.mode == "deterministic" and args.allow_groq:
        writer("Error: --allow-groq is valid only with --mode ai.")
        return 2
    if args.allow_groq:
        writer("Disclosure: normalized investigation information may be sent to Groq.")
    if args.allow_intelligence:
        writer("Disclosure: eligible public IP addresses may be sent to AbuseIPDB and AlienVault OTX.")
    try:
        if args.fixture:
            result = await run_fixture(
                runtime,
                fixture_name=args.fixture,
                request=args.request,
                threshold=args.threshold,
                window_minutes=args.window_minutes,
                mode=args.mode,
                allow_groq=args.allow_groq,
                allow_intelligence=args.allow_intelligence,
            )
        else:
            result = await run_public_ip(
                runtime,
                ip_address=args.ip,
                request=args.request,
                mode=args.mode,
                allow_groq=args.allow_groq,
                allow_intelligence=args.allow_intelligence,
            )
    except (CLIError, ValueError):
        writer("Error: the requested investigation could not be completed within the approved scope.")
        return 2
    except Exception:
        writer("Error: the application could not complete the investigation safely.")
        return 1
    writer(render_result(result))
    return 0


async def _list_fixtures(runtime: SentinelRuntime, writer: OutputFunction) -> int:
    """Run the bounded fixture-discovery operation."""
    try:
        fixtures = await runtime.list_fixtures()
    except CLIError:
        writer("Error: approved fixture discovery is unavailable.")
        return 2
    writer(render_fixtures(fixtures))
    return 0


async def _interactive_loop(
    runtime: SentinelRuntime,
    skills,
    tools,
    reader: InputFunction,
    writer: OutputFunction,
) -> int:
    """Keep one iterative menu loop without recursive calls or history growth."""
    while True:
        writer(render_menu())
        choice = _read(reader, "Select an option: ")
        if choice is None or choice == "0":
            writer("SentinelAI exiting. No automated remediation was performed.")
            return 0
        if choice == "1":
            await _interactive_fixture(runtime, reader, writer)
        elif choice == "2":
            await _interactive_ip(runtime, reader, writer)
        elif choice == "3":
            await _list_fixtures(runtime, writer)
        elif choice == "4":
            writer(render_skills_and_tools(skills, tools))
        elif choice == "5":
            writer(render_capabilities())
        else:
            writer("Invalid selection. Choose one of the numbered menu options.")


async def _interactive_fixture(runtime: SentinelRuntime, reader: InputFunction, writer: OutputFunction) -> None:
    """Collect bounded fixture workflow choices from approved metadata."""
    try:
        fixtures = await runtime.list_fixtures()
    except CLIError:
        writer("Unable to discover approved fixtures.")
        return
    writer(render_fixtures(fixtures))
    selection = _read(reader, "Fixture number (blank returns to menu): ")
    if not selection:
        return
    try:
        index = int(selection) - 1
        fixture_name = fixtures[index]["name"]
    except (ValueError, IndexError, KeyError, TypeError):
        writer("Invalid approved fixture selection.")
        return
    threshold = _bounded_int(reader, writer, "Failure threshold [3]: ", 3, 2, 100)
    window = _bounded_int(reader, writer, "Window minutes [15]: ", 15, 1, 120)
    if threshold is None or window is None:
        return
    request = _read(reader, "Investigation request (optional): ") or "Review the selected authentication fixture."
    mode, allow_groq = _choose_mode(reader, writer)
    allow_intelligence = _ask_yes_no(
        reader,
        writer,
        "Allow eligible public IPs to be sent to AbuseIPDB/OTX? [y/N]: ",
        default=False,
    )
    extra = [] if allow_groq or mode == "deterministic" else ["AI authorization was declined by the user."]
    try:
        result = await run_fixture(
            runtime,
            fixture_name=fixture_name,
            request=request,
            threshold=threshold,
            window_minutes=window,
            mode=mode,
            allow_groq=allow_groq,
            allow_intelligence=allow_intelligence,
            extra_limitations=extra,
        )
    except (CLIError, ValueError):
        writer("The fixture investigation could not be completed within the approved scope.")
        return
    writer(render_result(result))
    _pause(reader)


async def _interactive_ip(runtime: SentinelRuntime, reader: InputFunction, writer: OutputFunction) -> None:
    """Collect one explicit public IP and separate processing authorizations."""
    ip_address = _read(reader, "Public IP address (blank returns to menu): ")
    if not ip_address:
        return
    try:
        validate_public_ip(ip_address)
    except (InvalidPublicIP, TypeError):
        writer("That value is not an eligible public IP address; no network request was made.")
        return
    request = _read(reader, "Investigation request (optional): ") or "Review the authorized public IP intelligence."
    mode, allow_groq = _choose_mode(reader, writer)
    allow_intelligence = _ask_yes_no(
        reader,
        writer,
        "Allow this IP to be sent to configured intelligence providers? [y/N]: ",
        default=False,
    )
    extra = [] if allow_groq or mode == "deterministic" else ["AI authorization was declined by the user."]
    try:
        result = await run_public_ip(
            runtime,
            ip_address=ip_address,
            request=request,
            mode=mode,
            allow_groq=allow_groq,
            allow_intelligence=allow_intelligence,
            extra_limitations=extra,
        )
    except (CLIError, ValueError):
        writer("The public-IP investigation could not be completed within the approved scope.")
        return
    writer(render_result(result))
    _pause(reader)


def _choose_mode(reader: InputFunction, writer: OutputFunction) -> tuple[str, bool]:
    """Choose processing mode and obtain explicit Groq authorization."""
    while True:
        choice = _read(reader, "Mode: 1=deterministic, 2=AI-assisted: ")
        if choice in {"1", ""}:
            return "deterministic", False
        if choice == "2":
            authorized = _ask_yes_no(
                reader,
                writer,
                "Allow normalized investigation information to be sent to Groq? [y/N]: ",
                default=False,
            )
            return "ai", authorized
        writer("Choose 1 or 2.")


def _bounded_int(
    reader: InputFunction,
    writer: OutputFunction,
    prompt: str,
    default: int,
    minimum: int,
    maximum: int,
) -> int | None:
    """Read and validate one bounded integer without echoing unsafe input."""
    value = _read(reader, prompt)
    if value is None:
        return None
    if not value:
        return default
    try:
        parsed = int(value)
    except ValueError:
        writer(f"Enter an integer from {minimum} through {maximum}.")
        return None
    if not minimum <= parsed <= maximum:
        writer(f"Enter an integer from {minimum} through {maximum}.")
        return None
    return parsed


def _ask_yes_no(reader: InputFunction, writer: OutputFunction, prompt: str, *, default: bool) -> bool:
    """Read explicit yes/no authorization, defaulting safely to denial."""
    while True:
        value = _read(reader, prompt)
        if value is None or not value:
            return default
        if value.lower() in {"y", "yes"}:
            return True
        if value.lower() in {"n", "no"}:
            return False
        writer("Please answer yes or no.")


def _read(reader: InputFunction, prompt: str) -> str | None:
    """Read one input value while treating EOF as a safe return."""
    try:
        return reader(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        return None


def _pause(reader: InputFunction) -> None:
    """Pause without making menu navigation recursive."""
    _read(reader, "Press Enter to return to the main menu.")


def _has_invalid_argument_combination(args: argparse.Namespace, writer: OutputFunction) -> bool:
    """Reject options that could accidentally broaden an investigation scope."""
    informational = args.list_fixtures or args.skills_tools or args.capabilities
    has_scope = bool(args.fixture or args.ip)
    if informational and has_scope:
        writer("Error: informational options cannot be combined with an investigation scope.")
        return True
    if args.ip and (args.threshold != 3 or args.window_minutes != 15):
        writer("Error: threshold and window options apply only to fixture investigations.")
        return True
    if not has_scope and (args.allow_groq or args.allow_intelligence or args.request or args.threshold != 3 or args.window_minutes != 15):
        writer("Error: processing authorizations and investigation options require --fixture or --ip.")
        return True
    if not has_scope and args.mode != "deterministic":
        writer("Error: --mode requires --fixture or --ip in noninteractive use.")
        return True
    return False
