Phase 5.10 - first corrective iteration, CLI only.
Requires previous phases through 5.9 bridge. No replacement of official engine or Flask.
PYTHONPATH=. python3 -m cisco_defaults.cli_review --config /path/to/R-6NLG-DEFAULTS.cfg --mode both --out phase510_results
Use a new output directory each run. --ir accepts full canonical IR only, not compact web export. --mode complete is a declared assumption, not independent evidence.
Six explicit positive checks recovered on diagnostic IR; additionally reviews explicit banners and source routing. Defaults and applicability authorization remain unchanged. This is not full normative validation. Raw config normalization requires TTP.
