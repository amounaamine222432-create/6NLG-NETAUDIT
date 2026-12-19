#!/usr/bin/env python3
"""Proxy parsing boundary and include tests."""

from pathlib import Path
from tempfile import TemporaryDirectory

from engines.proxy.parsing import parse_config

passed = 0

with TemporaryDirectory() as tmp:
    base = Path(tmp)
    root = base / "config"
    root.mkdir()

    outside = base / "outside.conf"
    outside.write_text("http_port 9999\n")

    def check(name, condition):
        global passed
        assert condition, name
        passed += 1
        print(f"[PASS] {name}")

    # 1. Valid local include
    (root / "access.conf").write_text(
        "http_access deny all\n"
    )

    cfg = root / "squid.conf"
    cfg.write_text(
        "http_port 3128\n"
        "include access.conf\n"
    )

    result = parse_config(cfg, "squid", root)

    check(
        "Local include resolved",
        any(i["resolved"] for i in result["includes"])
    )

    # 2. Missing include
    cfg.write_text("include missing.conf\n")
    result = parse_config(cfg, "squid", root)

    check(
        "Missing include reported",
        bool(result["issues"])
    )

    # 3. Parent traversal
    cfg.write_text("include ../outside.conf\n")
    result = parse_config(cfg, "squid", root)

    check(
        "Parent traversal rejected",
        bool(result["issues"])
        and not any(i["resolved"] for i in result["includes"])
    )

    # 4. External absolute path
    cfg.write_text(f"include {outside}\n")
    result = parse_config(cfg, "squid", root)

    check(
        "External absolute path rejected",
        bool(result["issues"])
        and not any(i["resolved"] for i in result["includes"])
    )

    # 5. Symlink outside root
    link = root / "external.conf"
    link.symlink_to(outside)

    cfg.write_text("include external.conf\n")
    result = parse_config(cfg, "squid", root)

    check(
        "External symlink rejected",
        not any(i["resolved"] for i in result["includes"])
    )

    # 6. Cyclic include
    cfg.write_text("include squid.conf\n")
    result = parse_config(cfg, "squid", root)

    check(
        "Cyclic include detected",
        any("cyclic" in issue for issue in result["issues"])
    )

    # 7. Configuration outside root
    try:
        parse_config(outside, "squid", root)
    except ValueError:
        check("Configuration outside root rejected", True)
    else:
        raise AssertionError("External config accepted")

    # 8. Unsupported vendor
    try:
        parse_config(cfg, "unknown", root)
    except ValueError:
        check("Unsupported vendor rejected", True)
    else:
        raise AssertionError("Unsupported vendor accepted")

    # 9. NGINX context preservation
    ng = root / "nginx.conf"
    ng.write_text(
        "http { server { location / { "
        "proxy_pass http://backend; } } }"
    )

    result = parse_config(ng, "nginx", root)

    directive = next(
        d for d in result["directives"]
        if d["name"] == "proxy_pass"
    )

    check(
        "NGINX nested context preserved",
        len(directive["context"]) == 3
    )

    # 10. No automatic completeness
    check(
        "No automatic completeness declaration",
        result["context_complete"] is False
    )

print(f"\nP2 SAFETY VALIDATION: {passed}/10 PASS")
