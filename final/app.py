"""SentinelAI application entry point.

The module performs no MCP, provider, or model work when imported.  Startup
and resource discovery occur only when ``main`` is called as a script.
"""

from cli.interface import main


if __name__ == "__main__":
    raise SystemExit(main())
