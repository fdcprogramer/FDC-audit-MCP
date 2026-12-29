"""FDC Audit MCP & CLI: Full-Application Audit, White-Box Security & Assisted Code-Editing."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("fdc-audit")
except PackageNotFoundError:
    __version__ = "1.2.1"
