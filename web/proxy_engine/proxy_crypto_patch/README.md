# 6NLG — CIS 4.1.5 strict static criterion
Requires existing proxy_audit_validation/ and output/ir_validation/ alongside this folder. Does not change them. Run from project root:

    python3 proxy_crypto_patch/test_crypto.py output/benchmark_crypto.json
    python3 proxy_crypto_patch/crypto_check.py

Output: output/audit_crypto_final/report.json and per-IR verdicts. CIS v3.1.0 pp.100–102 uses TLS1.3-only as its strict configuration baseline, frontend ssl_prefer_server_ciphers off. This patch evaluates explicit/inherited protocol values, not actual cipher negotiation. It leaves absent protocol values, incomplete context and unmodelled TLS overrides UNKNOWN; no public server is assumed to share the laboratory OpenSSL. External runtime verification remains pending. No network access or configuration execution. A separate compatibility policy is not implemented here. Tests: 131 existing fixtures + 10 new targeted fixtures. No independent third-party certification.
