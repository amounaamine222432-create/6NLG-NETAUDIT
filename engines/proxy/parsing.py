"""Shared native parsing adapter for Squid and NGINX."""

import json
import os
from pathlib import Path

from web.proxy_engine.proxy_audit_validation.parse_normalize_proxy_v3 import (
    squid,
    nginx,
    process,
    flatten,
)

SUPPORTED_VENDORS = {"squid", "nginx"}


def parse_text(text, vendor, source="<memory>"):
    if vendor not in SUPPORTED_VENDORS:
        raise ValueError(f"Unsupported proxy: {vendor}")

    parser = squid if vendor == "squid" else nginx
    return parser(text, source)


def parse_config(config, vendor, root=None):
    if vendor not in SUPPORTED_VENDORS:
        raise ValueError(f"Unsupported proxy: {vendor}")

    config = Path(config).resolve(strict=True)

    if not config.is_file():
        raise ValueError("Configuration must be a file")

    root = Path(root or config.parent).resolve(strict=True)

    if not root.is_dir():
        raise ValueError("Root must be a directory")

    if not config.is_relative_to(root):
        raise ValueError("Configuration outside allowed root")

    # Native process preserves include resolution and source context.
    ast, ir = process(
        config,
        vendor,
        root,
        "synthetic",
    )

    return {
        "schema": "6nlg-proxy-parsing/1",
        "vendor": vendor,
        "source": ir["source"],
        "ast": ast,
        "directives": list(flatten(ast)),
        "files": ir["files"],
        "includes": ir["includes"],
        "issues": ir["issues"],
        "native_validation": "NOT_RUN",
        "context_complete": False,
        "native_v3_ir": {
            **ir,
            "context_complete": False,
        },
    }


def export_parsing(config, vendor, output, root=None):
    result = parse_config(config, vendor, root)

    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)

    fd = os.open(
        output,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )

    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write("\n")

    return result
