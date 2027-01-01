# 05_engines -- Deterministic Prompt-to-Code Rule Compiler & AST Mutation Tester

This directory contains the active prompt-to-code crystallization and AST mutation verification modules used by `vesper rules`:

1. **`rule_crystallizer.py`**: Scans Markdown rule files into mechanical vs judgment clauses, compiles 6 declarative rule kinds (`forbid_path`, `forbid_command_pattern`, `require_file_exists`, `max_file_bytes`, `forbid_regex_in_files`, `require_json_keys`) into G8 Zero-ACE pure-data JSON IR plus standalone stdlib validators and unit tests, and enforces line-slice SHA-256 conservation.
2. **`_rule_lexicon.py`**: Pure-ASCII (`byte < 128`) multilingual lexical cues and formatting-free Chinese triple-gate filesystem prohibition parser.
3. **`mutation_tester.py`**: Pure-stdlib AST hollow-validator linter (`HOLLOW_VALIDATOR`) and deterministic single-site AST mutation tester (`>= 80%` default mutation kill threshold) inside isolated symlink-safe temporary workspaces.
4. **`rule_receipt.py`**: Read-only Mechanical Displacement Receipt (`Prayers -> Breakers`) backing `vesper rules`, pairing the `38` active runtime locks in `python/01_contracts/builtin_mechanical_catalog.json` with a fail-closed 3-bucket host prose scanner (`COVERED_BY_BUILTIN`, `CODIFIABLE_TO_G8`, `KEEP_AS_PROSE`), honest dual-ledger accounting (`utf8_bytes_div_4`), and share-safe `0600` dark industrial SVG export (`760x380`, `#0B0F14`).

*(Early experimental `knowledge_graph.py`, `nightwatch_racer.py`, `jit_crystallizer.py`, and `tournament_arena.py` prototypes are archived in `contrib/labs/`.)*
