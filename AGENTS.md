# AGENTS

This repository contains ToCode, a Python-only binary exporter. ToCode takes one binary, IDA database, Android APK, or .NET assembly/bundle/package path and writes one source-like project directory for reverse-engineering agents.

## Scope

- Keep the project focused on the exporter CLI, the live MCP server (`tocode mcp`), and Python library modules.
- Do not add web UI, network servers, container wrappers, shortcuts, installers, or background services. The one long-running mode is the stdio MCP server, started by an MCP client and ending with it.
- Do not add chat, report generation, or secondary analysis stages.
- Export one project tree from one binary or IDA database: raw decompiler output, assembly, summaries, section data, JSON metadata, optional IDA database, and optional scanner-friendly C.
- Generated export trees must include their own `AGENTS.md` for agents analyzing that exported binary.

## Project Layout

- `src/tocode/cli.py`: command-line entry point for `tocode` (subcommands `mcp`, `sync`, `skill` are dispatched before the flat parser).
- `src/tocode/live/`: the live layer. `jsonrpc.py` stdio MCP transport (standard library), `server.py` `tocode mcp` entry, `tools.py` the tool table (schemas, annotations, timeouts), `sessions.py` worker lifecycle (one spawned process per session, cap, idle close, timeouts, crash recovery), `targets.py` what `open` resolves to, `worker.py` the per-session process and query/eval operations, `edits.py` edit tools per backend and saving, `sync.py` incremental export updates and the `decompile_binary` operation, `setup.py` `tocode sync`, `tocode skill install`, and MCP client registration. .NET sessions: `dotnet_live.py` (`DotnetLiveSession`, picked by `worker.open_session` for `backend == "dotnet"`), `dotnet_edits.py` (the edit log and renames), `dotnet_sync.py` (rewrites the touched types' `.cs`/`.il` and the documents).
- `src/tocode/syncstate.py`: what an export keeps for `sync` (`.tocode/sync/manifest.json` with the file layout, `.tocode/sync/renders/` with each function's render).
- `src/tocode/skill/`: the agent skill (`SKILL.md`, `references/*.md`), shipped as package data.
- `src/tocode/__init__.py`: package version and `export_from_binaryview()`, the in-UI Binary Ninja library entry.
- `src/tocode/analysis.py`: backend-neutral binary inventory and call graph normalization.
- `src/tocode/backends/`: IDA Domain, radare2, angr, and Binary Ninja (`binja_headless.py` over the in-process `binaryninja` API, `binja_mcp.py` over Binary Ninja's MCP server, `binja.py` over RPyc or an injected UI view) session adapters, plus the ASC/droidasc APK backend (`asc.py`: APK set discovery, DEX inventory, worker-side class decompilation).
- `src/tocode/backends/dotnet.py` / `dotnet_pe.py`: .NET backend (input discovery for assemblies, apphosts, single-file bundles and NuGet packages; dnlib inventory; pure-Python PE/CLR/bundle parsing and IL token scan; worker-side C#/IL decompilation). `backends/dotnet_libs.py` downloads dnlib and ICSharpCode.Decompiler on demand (ask once, hash-pinned) into a per-user folder.
- `src/tocode/dotnet.py`: .NET export pipeline; `dotnet_metadata.py`: .NET JSON documents and the generated `AGENTS.md`.
- `src/tocode/apk.py`: APK export pipeline (extraction, decompile pool, resource decoding, metadata); `apk_metadata.py`: manifest parsing and Android JSON documents; `apk_native.py`: extraction and background native export of every `.so`.
- `src/tocode/links/`: pure-Python link facts for folder exports (no backend involved): `sniff.py` file kinds; `binfmt_elf.py`, `binfmt_pe.py`, `binfmt_macho.py` (thin/fat, chained fixups, bind opcodes, export trie), `binfmt_dotnet.py` (dnlib-free metadata tables, signatures, P/Invoke); `inventory.py` folder scan; `resolve.py` loader rules per platform; `bind.py` symbol binding; `names.py` backend-name matching keys.
- `src/tocode/folder.py`: folder export orchestration (plan, job keys and resume state in `.tocode-folder/`, isolated processes per binary run in parallel by `NativeRunner`, the overall bar plus one row per running binary); `folder_links.py`: joins link facts to the exports (`mappings.json`, per-file enrichment); `folder_annotate.py`: line-stable `tocode-link:` source comments; `folder_docs.py`: master `AGENTS.md`/JSON.
- `src/tocode/exporter.py`: project writer, function rendering, worker-session rendering, generated export `AGENTS.md`.
- `src/tocode/metadata.py`: JSON metadata and triage documents.
- `src/tocode/golang.py`: Go `pclntab` decoder (function names, packages, source files) used to lay Go programs out by package.
- `src/tocode/cluster.py`: call-graph clustering.
- `src/tocode/parallel.py`: worker-count selection.
- `src/tocode/schema.py`: dataclasses shared across the exporter.
- `tests/`: unit tests for algorithms, CLI helpers, and export tree generation.
- `eval/`: the blind source-recovery benchmark (`recover.py`, `corpus/`): a headless agent with only ToCode recovers a stripped program's source and a judge scores it. Not shipped in the package; run it after changing the live tools or the skill.

## Export Contract

The CLI accepts a regular binary file or IDA database and writes a project directory containing:

- `src/raw/**/*.c`
- `src/raw/**/*.asm`
- `src/raw/**/*.summary`
- `include/*.h`
- `data/*.bin`
- `data/variables.json`
- `data/variables_interesting.json`
- `function-index.json`
- `functions.json`
- `sections.json`
- `strings.json`
- `imports.json`
- `exports.json`
- `relocations.json`
- `reachable.json`
- `cluster-graph.json`
- `triage.json`
- `project.json`
- `export-manifest.json`
- `tocode.log`
- generated export `AGENTS.md`
- generated export `CLAUDE.md`
- `.tocode/sync/manifest.json` and `.tocode/sync/renders/*.json` (what `sync` updates from)

When the IDA backend is used, the export also contains:

- `<binary>.i64` or `<binary>.idb`

When the headless Binary Ninja backend is used, the export also contains:

- `<binary>.bndb`

When `--tree` is passed, the export also contains:

- `src/tree/**/*.c`
- `function-index-tree.json`

Go programs (detected by the runtime function table, `pclntab`, which `golang.py` decodes from the binary for Go 1.2 to current, any backend) lay `src/raw` out by package instead of by cluster:

- `src/raw/<package import path>/<source file stem>.c` (`.asm`, `.summary` alongside; split as `<stem>_<n>` over 50 functions)
- `src/raw/native/**` for functions outside Go packages (cgo, C runtime, functions the table does not list)
- `functions.json` rows carry `go_name` and `go_package`; `decl_file`/`decl_line` come from the table when debug info gives none

The table is mapped onto the backend's function starts, so renames in the database keep their folders. IDA databases are read through `IdaSession.database_bytes`, so a `.i64` without its input file works too.

APK input (`.apk`, `.apks`, `.xapk`) uses the ASC backend and writes instead:

- `src/raw/<package>/**/*.java` (one file per class, folders are Java packages; no clusters, no summaries)
- `AndroidManifest.xml`, `manifest.json`, `classes.json`, `package-graph.json`, `native-libs.json`
- `functions.json`, `function-index.json`, `strings.json`, `imports.json`, `exports.json`, `sections.json`, `reachable.json`, `triage.json`, `project.json`, `export-manifest.json` (same shapes as the native export where applicable)
- `lib/<abi>/*.so` (every native library, always extracted) and `native/<abi>/<lib>/` (a full nested ToCode export per library, all ABIs, unless `--no-native`)
- `data/apk/**` (all other entries verbatim), `data/res/**/*.xml`, `data/resources.json`
- `tocode.log`, generated `AGENTS.md` and `CLAUDE.md`

`base.apk` merges sibling `split_*.apk` files unless `--no-splits`; bundles are unpacked and merged. `--backend` selects the native backend for the `.so` exports (`binja` needs the headless API).

.NET input (a managed PE, an apphost launcher with its `.dll`, a single-file bundle, or a `.nupkg`; detected by content, `--as-native` opts out) uses the .NET backend and writes instead:

- `src/raw/<Assembly>/<Namespace>/**/<Type>.cs` and `<Type>.il` (C# and IL with raw bytecode per top-level type; nested types inside), `src/raw/<Assembly>/Properties/AssemblyInfo.cs` and `Manifest.il`, `src/raw/<Assembly>/<Assembly>.csproj`
- `assemblies.json`, `types.json`, `namespace-graph.json`, `resources.json`, `container.json`, `native-libs.json`
- `functions.json`, `function-index.json` (`c` = C#, `asm` = IL), `strings.json`, `imports.json`, `exports.json`, `sections.json`, `reachable.json`, `triage.json`, `project.json`, `export-manifest.json`
- `data/resources/<Assembly>/*` (embedded resources, `.resources` decoded to JSON), `data/assemblies/*` and `data/<bundle|nupkg>/*` (extracted container entries)
- `lib/<arch>/*` and `native/<arch>/<lib>/` for mixed-mode code, bundled native libraries, and P/Invoke targets next to the input (unless `--no-native`)
- `tocode.log`, generated `AGENTS.md` and `CLAUDE.md`

Framework/runtime assemblies and native runtime libraries inside bundles and packages are inventoried but only decompiled with `--include-framework`.

## Development

- Prefer `uv` for local commands.
- Package entry point: `tocode`.
- Keep generated text, environment variables, and user-visible strings branded as ToCode.
- Keep status output concise but informative. Progress bars are handled by `tqdm` through `Progress.bar(...)`.
- Use `apply_patch` for manual edits.
- Do not commit generated export directories such as `here/`, `ls/`, `*_decompiler/`, or `*_decompiled/`.
- Folder links must come only from import/load tables and loader rules; never add name-similarity or string-based (`dlopen`/`LoadLibrary`) links. `links/names.py` keys only locate a backend's function for a symbol the tables already bound.
- Source annotations must never add or remove lines (`folder_annotate` asserts it); line ranges in the JSON depend on it.
- Folder runs export `--parallel-files` binaries at once (auto: one per CPU, capped by free memory at `TOCODE_NATIVE_MIN_FREE_MB` each), largest first, each with `-j` workers (auto: capped at its CPU share through `TOCODE_MAX_DECOMPILE_WORKERS` in the child). `NativeRunner` starts a file only when a slot is free and memory allows it on top of files still ramping up; an export killed by a signal while others ran is retried once, alone. `save_state` is locked (exports finish on their own threads); Ctrl-C kills every running export and leaves it pending, never failed, so a rerun resumes it from its own checkpoint. APK/.NET native libraries still run one at a time (`parallel=1`).
- Folder runs print one overall bar and one row per running binary; nested export logs go to `tocode.log` only. Keep per-file terminal output to failures.

## Dependencies

- Runtime dependencies belong in `pyproject.toml` and `uv.lock`.
- IDA Domain is the preferred backend when available.
- radare2/r2pipe is a fallback backend.
- angr is the optional pure-Python fallback backend (`[angr]` extra).
- ASC (`droidasc`, PyPI) is the APK/DEX backend and a core runtime dependency. It pulls androguard. `backends/asc.py` is the only module that imports it; it pre-imports the modules ASC would otherwise stub in `sys.modules` and silences androguard's loguru logging. Class decompilation is not thread-safe, so it runs in spawned worker processes (recycled in rounds; do not use `max_tasks_per_child`, it deadlocks spawn pools on some CPython builds). The big per-method/per-class/per-string JSON documents are streamed row by row (`apk_metadata.write_json_rows`), never built as one object.
- APK native libraries are exported by `apk_native.py` on a background thread, each `export_binary` in its own spawned process so a backend OOM-kill or crash only fails that library (`native-libs.json` status). The thread waits for `TOCODE_NATIVE_MIN_FREE_MB` (default 1024) of free memory before starting each library so it does not starve the DEX pool. `TOCODE_WORKER_TMP_DIR` also places the unpacked `.apks` bundle.
- The .NET backend needs `pythonnet` (core dependency, pinned per Python version) and a .NET 9+ runtime on the host. Never commit or package DLLs: dnlib 4.5.0 and ICSharpCode.Decompiler 11.1 are downloaded from nuget.org by `backends/dotnet_libs.py` after the user agrees (asked once, remembered; `tocode --setup-dotnet` for non-interactive use). Their `.nupkg` and DLL SHA-256 hashes are pinned in `LIBRARIES` and checked at download time only (normal runs check presence; `--setup-dotnet` re-verifies). To bump a version, update both hashes. ICSharpCode.Decompiler 11 needs System.Reflection.Metadata 9, hence .NET 9+. Decompilation runs in spawned worker processes (recycled per round; a batch that crashes or hangs a worker is retried type by type so only the culprit fails). Tests must not require .NET: use `tests/dotnet_fixtures.py` (synthetic PE/bundles) and fake sessions; runtime-backed tests skip without it.
- Binary Ninja comes after IDA in `auto` (IDA, the headless Binary Ninja API,
  radare2, angr). The `binaryninja` module is supplied by the Binary Ninja
  install (headless or in-UI) or the remote VM, so it is not a pip dependency.
  `rpyc`, the client for [binja-headless](https://github.com/hugsy/binja-headless),
  is a core runtime dependency so the backend works out of the box.
- Pin new dependencies exactly (`==`) and capture them in `uv.lock`.
- Keep dependencies minimal and tied to exporting a project.

## Live server (MCP) and sync

- `tocode mcp` speaks MCP over stdio. Nothing but protocol may reach fd 1:
  `server.protect_stdout` moves it to stderr before backends load, and workers
  log to `<export>/.tocode/live.log`.
- Every session is a spawned worker process (`sessions.SessionManager`): a
  backend crash, OOM kill, or a call past its timeout stops only that worker,
  which reopens on the next call (the reply says unsaved edits were lost).
  Keep backend calls out of the supervisor process.
- `open` is lazy: it runs the backend's analysis and `collect()`, never a
  decompilation or an export; keep per-function decompiler work out of it. A
  full export happens only through `decompile_binary` (or `open` with
  `export=true`). It saves the session's edits and renders like the CLI, in
  processes on copies of the database: decompiling the whole program in the
  live database would store guessed types there, which `sync` takes for edits.
  Only edits that cannot be saved (r2) make it render in the session. After it,
  `Target.attach_export` makes the session the export's, in the worker and in
  the supervisor's copy: edits save into the export's own database.
- Database edits go through `live/edits.py` only, so each edit records the
  functions it makes stale (`LiveSession.dirty`); add a backend method there
  rather than calling backend APIs from tools. angr is query-only.
- `sync` never renumbers or rewrites a source file whose content did not
  change; existing functions keep their file, new ones join a caller's file
  (else `discovered.c`). It rewrites metadata through the exporter's own
  writers (`_write_metadata(publish=False)`), and refreshes folder links when
  the export belongs to a folder export.
- `CheckpointStore.complete()` keeps the renders for sync and removes only the
  checkpoint's own files; `.tocode/` also holds sync state and live logs.
- .NET live: the database is the edit log `<export>/.tocode/dotnet/edits.json`
  (edits addressed by assembly and metadata token), replayed onto the
  original input on open; `patched/<Assembly>.dll` are renamed copies written
  from it (tokens preserved). Renames change dnlib objects and update only the
  affected inventory records and name-index entries; patched copies are
  written when a query decompiles an edited assembly; the inventory reloads
  once per sync. Local renames and comments are text edits applied when C# is
  rendered (neither lives in metadata). Keep edits O(what they touch): use the
  reverse indexes (`member_owner`, `field_users`, the word index) rather than
  scanning all methods or files.
- `src/tocode/skill/references/tools.md` is generated from `live/tools.py`
  (`python -m tocode.live.tools > src/tocode/skill/references/tools.md`);
  `tests/test_live_setup.py` fails when it is stale.
- The skill, tool descriptions, and server instructions must never use names
  from `eval/corpus` (the benchmark would no longer be blind); a test checks.
- Tests drive the real server through `tests/live_client.py` against the
  on-disk fake Binary Ninja (`tests/fake_binja/`, which supports the edit
  API); the `export` fixture in `tests/conftest.py` builds a fake export.

## Binary Ninja backend

Three transports (`--binja-transport auto|headless|mcp|rpyc`); `auto` tries them
in this order: headless when a file is given and the API passes its license
check, then MCP, then RPyc.

- Headless (`backends/binja_headless.py`, a license that allows headless use):
  `BinjaHeadlessSession` subclasses `BinjaSession` over a view this process
  loaded, so it takes a file like IDA: folders, APK `.so` and .NET native code
  work, and `.bndb` input always routes here (or to MCP/RPyc without the API).
  `base.discover_binja_dir` finds the API (`--binja-dir`, `TOCODE_BINJA_DIR`,
  `BN_INSTALL_DIR`, `install_api.py`'s `binaryninja.pth`, install paths);
  `TOCODE_DISABLE_BINJA_HEADLESS=1` turns it off (tests set it).
  `--binja-license` / `TOCODE_BINJA_LICENSE` names a license file that
  `import_binaryninja` passes to `core_set_license` before the first core call
  (the CLI exports the variable so workers and per-binary processes inherit it);
  never log, print, or inspect license contents. The core
  refuses a non-headless license on first use, not on import:
  `headless_problem()` checks before choosing it, and `create_analyzer` retries
  `auto` with binja skipped when opening fails. Analysis runs in `analyze()` and
  is saved as `<sha256>.v<N>.bndb` in `TOCODE_BINJA_CACHE_DIR` (default
  `~/.cache/tocode/binja`); bump `_BNDB_CACHE_VERSION` when the build changes.
  An unreadable cache is rebuilt. Render workers (`worker_backend =
  "binja-headless"`) each open that `.bndb`; the parent closes its view while
  they run and `read_bytes` reopens it for `data/*.bin`. The database is
  published into the export like the IDA `.i64`. `tests/fake_binja/` is a fake
  API on disk so spawned workers can import it.
- MCP (Binary Ninja 6+): `backends/mcp_client.py` is a standard-
  library MCP client (streamable HTTP, JSON or SSE responses); `backends/
  binja_mcp.py` maps the `bn_*` tools to the session interface. List tools return
  paginated Markdown tables (front matter with `nextOffset`, `\|` escapes) and
  decompile/disassembly return fenced text; keep parsing in `mcp_client.py`. The
  server has one global active view: the session activates its view, re-checks it
  every `ACTIVE_CHECK_EVERY` calls, and restores the user's view on close. Files
  opened via `bn_open_item_open` stay open (the UI refuses to discard analysis
  without its prompt). Section bytes come from `read_bytes` (`bn_memory_read`),
  since the input may be a `.bndb`. `--binja-transport auto|mcp|rpyc`,
  `--binja-mcp-url` / `TOCODE_BINJA_MCP_URL` (default `http://127.0.0.1:24642/mcp`).
  Never call mutating `bn_*` tools from the exporter.
- RPyc (any license): run binja-headless inside a running Binary
  Ninja, then `tocode --backend binja --binja-host <ip>`. It exports an already
  **loaded** view (the binary positional is optional). Configure the connection
  with `--binja-host`/`--binja-port` or `TOCODE_BINJA_HOST` / `TOCODE_BINJA_PORT`
  (defaults `127.0.0.1:18812`).
- Choosing the view (MCP/RPyc): MCP defaults to the active view, RPyc to the
  focused view (the one binja-headless exposes as `conn.root.bv`).
  `--list-binja` prints every open view with an index;
  `--binja-view N` exports that index; `--all-views` exports every open view, each
  into its own folder under `-o` (or the cwd). Active-context lookup is Qt-main-
  thread bound and unavailable over RPyc, so the focused view comes from
  `conn.root.bv`; open views are enumerated through `binaryninjaui.UIContext` via
  the service's remote `eval`. If no view is open, a binary path argument is
  remote-loaded as a fallback.
- In the Binary Ninja UI: call `tocode.export_from_binaryview(bv, out_dir)` from
  the scripting console (`bv` is the live view; `binaryninja` is imported
  locally). It runs the same export pipeline as the CLI.
- UI, MCP, and RPyc render serially against the live view (`parallel_safe =
  False`, and `binja` is excluded from `exporter.TIMEOUT_WORKER_BACKENDS`): a
  live `BinaryView` / RPyc connection cannot be pickled into a worker process.
  Do not add them to the spawned-worker path; only `binja-headless` workers,
  which reopen the `.bndb`, belong there.

## Verification

Run focused checks after changes:

```bash
uv run --extra dev pytest -q
python3 -m compileall src tests
```

Run the full local CI/quality gate when changing shared behavior:

```bash
./ci-local.sh
```

On Windows PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\ci-local.ps1
```

For backend-sensitive changes, also run a real export when IDA is available:

```bash
uv run tocode /bin/true -o /tmp/tocode-check --backend auto -j 2
```

Confirm the generated project matches the export contract above.
