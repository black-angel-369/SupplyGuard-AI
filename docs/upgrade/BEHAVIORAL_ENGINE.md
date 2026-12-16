# SupplyGuard — Engine 1: Behavioral Code Analysis and Version Diffing (Phase 3)

Engine 1 reads the source of a package version, works out which potentially dangerous capabilities it has, and compares them with a **baseline** version (normally the previously published one). It reports what is **newly introduced**, what was already there, install-time and import-time execution, and obfuscation. Each finding comes with file paths, line numbers and evidence.

**Static indicators are suspicious signals, never verdicts of maliciousness.** A finding says what the code *can* do and whether that is new. It does not say the package is malicious.

**Safety guarantees**
- The analyzed code is **never executed, imported, required, evaluated or installed**.
- JavaScript is parsed by tree-sitter from bytes, and Python by `ast.parse`, which compiles with `PyCF_ONLY_AST` and never produces a code object.
- Archives are read in memory by the Phase 2 safe readers.
- Two sentinel tests enforce this:
  - `test_analysis_never_executes_package_code`: `subprocess`, `os.system`, `eval` and `exec` raise if called.
  - `test_python_analysis_only_parses`: `compile` must always carry `PyCF_ONLY_AST`.

Code: `ml_engines/behavioral/` (package-style imports). Orchestrator stage: `backend/services/behavioral_stage.py`.

---

## 1. Modules

| Module | Responsibility |
|---|---|
| `js_parser.py` | tree-sitter loading (JS, TS, TSX grammars), `ParsedSource`, ERROR-node ratio, size caps |
| `capability_rules.py` | the declarative rule table (§3), shared literal patterns, `match_event` |
| `capability_extractor.py` | JS/TS event extraction (tree-sitter queries + alias walk), package profile (`extract`) |
| `fallback_scanner.py` | conservative regexes for files that do not parse |
| `obfuscation.py` | file metrics: entropy, blobs, `_0x` identifiers, escapes, rotation, long lines, bidi, minified |
| `install_scripts.py` | npm lifecycle scripts, install targets, entry points |
| `package_diff.py` | file / capability / manifest diff, PyPI release checks |
| `context_filter.py` + `context_profiles.json` | false-positive reduction and combination patterns |
| `behavioral_engine.py` | `BehavioralEngine`, `BehavioralResult`, process pool, cache, findings, `snapshot_from_tarball_bytes` |
| `python/py_parser.py` | `ast.parse` (then `feature_version=(3, 8)`), else regex fallback |
| `python/py_capability_rules.py` | Python name sets (decoders, sinks, env getters, reviewed build backends) |
| `python/py_capability_extractor.py` | Python AST visitor with alias and taint tracking, `extract_python` |
| `python/py_install_vectors.py` | setup.py, pyproject.toml, `.pth`, sitecustomize, `__init__` side effects, entry points |
| `python/py_obfuscation.py` | `chr()` chains, string-assembled imports, PyArmor runtimes |
| `models.py` | `CapabilityHit`, `FileMetrics`, `PackageCapabilityProfile`, `SnapshotView`, snippet sanitizer |
| `testing_packages.py` | builds fixture scenarios (`tests/fixtures/*.txt`) into in-memory archives |
| `cli.py` | investigator CLI (§10) |

### Parser versions

All three are pinned in `backend/requirements.txt`. Prebuilt `win_amd64` wheels for Python 3.12 were downloaded and verified on 2026-10-28:

| Package | Version | Wheel |
|---|---|---|
| tree-sitter | 0.26.0 | `cp312-cp312-win_amd64` |
| tree-sitter-javascript | 0.25.0 | `cp310-abi3-win_amd64` (also parses JSX) |
| tree-sitter-typescript | 0.23.2 | `cp39-abi3-win_amd64` (`typescript` and `tsx`) |

**Timeouts.** tree-sitter 0.26 removed the per-parse timeout. Its replacement, `progress_callback`, **crashed the interpreter (segfault) on Windows** in our tests, both when cancelling and when not cancelling, so it is not used. Parsing is bounded instead by:
- the per-file cap (2 MB, `skipped_large_file`);
- the per-package cap (20 MB of source, `package_byte_budget`);
- the per-package process timeout (§8).

---

## 2. Pipeline

```
SourcePair (Phase 2) ──► payload of plain dicts (no tree objects)
                          │   process pool, one package per task, 20 s timeout
                          ▼
   extract(installed) ─┐
   extract(baseline)  ─┴─► package_diff.diff ─► context_filter.score ─► findings
                                                                     ─► package_signal, confidence
```

1. **Snapshot view.**
   - npm: the tarball.
   - PyPI: the preferred wheel (`py3-none-any`, then other `none-any`, then the first wheel), plus the sdist's `setup.py`, `setup.cfg` and `pyproject.toml`. If there is no wheel, the sdist alone.
2. **Extraction.** Every analyzable file is parsed, and its syntax tree becomes events (§3) and file metrics (§4).
   - npm files: `.js .cjs .mjs .jsx .ts .tsx .mts .cts`. `.d.ts` declaration files are skipped and counted as `declaration_files`.
   - PyPI files: `.py`. `.pyi` stubs are skipped and counted as `stub_files`.
   - Archive anomalies, binaries and install vectors are added as hits.
3. **Diff** against the baseline profile (§5).
4. **Context scoring** and combination patterns (§6).
5. **Findings**:
   - Introduced and no-baseline hits are grouped per rule and file; pre-existing hits are grouped per rule.
   - At most 5 evidence items per finding, and at most 60 findings per package (`findings_truncated`).
   - Two findings with the same `id` (same category and first evidence location) are merged, and the weaker one's evidence is kept.

### JavaScript extraction

The extractor runs tree-sitter **queries** (S-expression patterns, evaluated in C) for:
- `call_expression`, `new_expression`, `member_expression`, `subscript_expression`;
- `string`, `template_string`;
- `import_statement`, `export_statement` (with source);
- `variable_declarator`, `assignment_expression`, `for_in_statement`.

**Alias tracking** is a document-order walk over declarations and imports, done twice so aliases of aliases resolve:
- `const cp = require('child_process'); cp.exec()`
- `const { exec: run } = require('node:child_process'); run()`
- `import * as cp from 'child_process'`, `import { exec as run } from ...`
- `util.promisify(cp.exec)`
- `require('child_process').exec`
- escaped names like `'\x63hild_process'`
- `globalThis.` / `window.` prefixes are stripped.

Scope is the whole file, so shadowing is not tracked.

**Decode-then-execute:** a variable assigned from `Buffer.from(x, 'base64'|'hex'|…)` or `atob()`, in the same function or at module level, or such a decode inside the arguments, reaching one of these sinks:
- `eval`, `Function`
- `vm.*`, `module._compile`
- `require`
- `child_process.*`

### Python extraction

An `ast.NodeVisitor` resolves aliases:
- `import x as y`, `from x import y as z`
- `__import__('os')`, including assembled names like `__import__('o'+'s')`
- `getattr(os, 'system')`
- `Path(...)` methods

It marks every event with `module_level` (outside functions; class bodies count as module level, since they run at import).

**Taint** is per scope, in source order. The result of any of these decoders taints the variable it is assigned to:
- `base64.*decode`, `zlib/lzma/bz2/gzip.decompress`
- `codecs.decode`, `bytes.fromhex`, `binascii.*`
- Python 2 `"…".decode("base64")`

A tainted variable reaching `exec/eval/compile`, `marshal.loads`, `types.FunctionType/CodeType` or `subprocess/os.system` is a decode-then-execute flow.

**Fallback:** `ast.parse(source)`, then `ast.parse(source, feature_version=(3, 8))`. If both fail (typically Python 2 code), the file is scanned with regexes.

---

## 3. Rule catalogue

81 rules in total. Severity and signal are **base** values before the context modifiers (§6).

| Category | Rules |
|---|---|
| process_execution | 7 |
| network_access | 8 |
| filesystem_destructive | 7 |
| env_access | 4 |
| credential_access | 2 |
| dynamic_code_execution | 11 |
| obfuscation | 11 |
| minified_code | 1 |
| install_script | 14 |
| import_time_execution | 3 |
| native_binary | 1 |
| compiled_bytecode | 1 |
| archive_anomaly | 1 |
| dependency_change / entry_point_change | 1 / 1 |
| release_artifact | 2 |
| combination | 6 |

| Rule id | Category | Ecosystems | Base severity | Base signal | Matches |
|---|---|---|---|---|---|
| `js.proc.import` | process_execution | npm | low | 0.35 | require/import of `child_process` (`node:` too, destructured too) |
| `js.proc.exec` | process_execution | npm | medium | 0.5 | `exec/execSync/spawn/spawnSync/execFile/execFileSync/fork` through the module or an alias |
| `js.proc.shell_download` | process_execution | npm | high | 0.8 | the above with a literal containing curl, wget, powershell, Invoke-WebRequest, `bash -c`, `sh -c`, `/dev/tcp`, nc |
| `js.proc.native_binding` | process_execution | npm | high | 0.7 | `process.binding`, `process.dlopen`, `process._linkedBinding` |
| `py.proc.exec` | process_execution | pypi | medium | 0.5 | `subprocess.*`, `os.system/popen/exec*/spawn*/posix_spawn/startfile`, `pty.spawn`, `commands.*`, asyncio subprocesses |
| `py.proc.shell_download` | process_execution | pypi | high | 0.8 | the above with a download/shell literal |
| `py.proc.import` | process_execution | pypi | info | 0.15 | import of subprocess/pty/commands |
| `js.net.module` | network_access | npm | low | 0.35 | http, https, net, tls, dgram, dns, http2 (`node:` too) |
| `js.net.library` | network_access | npm | low | 0.3 | axios, node-fetch, got, request, undici, cross-fetch, isomorphic-fetch |
| `js.net.request` | network_access | npm | medium | 0.5 | `<module>.request/get/connect/createConnection/createSocket/lookup/resolve` |
| `js.net.global` | network_access | npm | low | 0.35 | global `fetch`, `XMLHttpRequest`, `WebSocket` |
| `net.url_literal` | network_access | both | info | 0.15 | URL literal; **host only** recorded; documentation hosts (github.com, w3.org, …) and localhost ignored |
| `net.ip_literal` | network_access | both | medium | 0.5 | external IPv4 (loopback, private and link-local excluded; version strings never match) |
| `py.net.module` | network_access | pypi | low | 0.3 | socket, urllib.request, http.client, requests, httpx, aiohttp, urllib3, ftplib, smtplib, paramiko, … |
| `py.net.request` | network_access | pypi | medium | 0.5 | `requests.get/post/…`, `urlopen`, `socket.socket/create_connection`, `HTTP(S)Connection`, `ClientSession`, `FTP`, `SMTP`, `SSHClient` |
| `js.fs.destructive` | filesystem_destructive | npm | low | 0.3 | fs / fs.promises / fs-extra `rm, rmSync, rmdir, unlink, truncate, chmod, remove, emptyDir` |
| `js.fs.rimraf` | filesystem_destructive | npm | low | 0.3 | import of rimraf / del / trash |
| `js.fs.sensitive_destructive` | filesystem_destructive | npm | high | 0.75 | the destructive calls on a path with `os.homedir()`, `process.env.HOME/USERPROFILE/APPDATA`, `/etc`, `C:\`, `..`, `~` |
| `js.fs.sensitive_write` | filesystem_destructive | npm | high | 0.65 | `writeFile/appendFile/createWriteStream/copyFile/rename…` on such a path |
| `py.fs.destructive` | filesystem_destructive | pypi | low | 0.3 | `shutil.rmtree`, `os.remove/unlink/rmdir/removedirs/chmod/truncate`, `Path().unlink/rmdir/chmod` |
| `py.fs.sensitive_destructive` | filesystem_destructive | pypi | high | 0.75 | on paths from `expanduser`, `Path.home()`, `os.environ['HOME'…]`, `/etc`, `C:\` (also through a variable) |
| `py.fs.sensitive_write` | filesystem_destructive | pypi | high | 0.65 | `open(..., 'w'/'a'/'x')`, `write_text`, `shutil.copy/move` to such a path |
| `env.read_benign` | env_access | both | info | 0.03 | NODE_ENV, DEBUG, CI, PATH, TERM, `npm_config_*`, PYTHONPATH, … |
| `env.read` | env_access | both | info | 0.12 | any other single read (and computed names) |
| `env.read_sensitive` | env_access | both | high | 0.65 | NPM_TOKEN, NODE_AUTH_TOKEN, GITHUB_TOKEN, GH_TOKEN, CI tokens, `AWS_*`, `AZURE_*`, `GCP_*`/GOOGLE_APPLICATION_CREDENTIALS, `*_SECRET`, `*_KEY`, `*_PASSWORD`, `*_TOKEN`, PYPI_TOKEN, TWINE_PASSWORD |
| `env.bulk_enumeration` | env_access | both | high | 0.7 | `Object.keys/entries/values/assign`, `JSON.stringify`, `...process.env`, `for…in`, `process.env` passed to a call; `dict()`/`json.dumps()`/`sorted()`… of `os.environ`, `.copy/items/keys/values()`, iteration, `{**os.environ}` |
| `cred.path_literal` | credential_access | both | medium | 0.55 | `.npmrc .yarnrc .pypirc .netrc pip.conf .ssh id_rsa id_ed25519 .aws/credentials .gitconfig .git-credentials .docker/config.json .kube/config`, browser profile files (Login Data, Local State, Cookies), wallet directories, `/etc/passwd`, `/etc/shadow` |
| `py.cred.keyring` | credential_access | pypi | medium | 0.45 | import of keyring |
| `js.dyn.eval` / `js.dyn.function` | dynamic_code_execution | npm | medium | 0.5 / 0.45 | `eval(...)`; `new Function` / `Function(...)` |
| `js.dyn.vm` | dynamic_code_execution | npm | medium | 0.5 | `vm.runInNewContext/runInThisContext/runInContext/Script/compileFunction`, `module._compile` |
| `js.dyn.require` | dynamic_code_execution | npm | low | 0.3 | `require(x)` / `import(x)` with a non-literal argument |
| `js.dyn.timer_string` | dynamic_code_execution | npm | medium | 0.5 | `setTimeout/setInterval/setImmediate` with a string first argument |
| `py.dyn.exec` | dynamic_code_execution | pypi | medium | 0.5 | `exec`, `eval`, `compile` |
| `py.dyn.import` | dynamic_code_execution | pypi | low | 0.3 | `__import__` / `importlib.import_module` with a non-literal argument |
| `py.dyn.marshal` | dynamic_code_execution | pypi | high | 0.75 | `marshal.loads/load` |
| `py.dyn.code_object` | dynamic_code_execution | pypi | high | 0.7 | `types.FunctionType/CodeType` |
| `py.dyn.pickle_embedded` | dynamic_code_execution | pypi | high | 0.7 | `pickle/cPickle/dill.loads` of a literal or decoded value |
| `py.dyn.ctypes` | dynamic_code_execution | pypi | medium | 0.5 | `ctypes.CDLL/WinDLL/…LoadLibrary` of a non-system library |
| `obf.high_entropy_literal` | obfuscation | both | medium | 0.45 | literal ≥ 200 chars, entropy ≥ 4.5 bits/char (`math.log2`), not prose (§4) |
| `obf.encoded_blob` | obfuscation | both | low | 0.35 | base64 ≥ 200 chars (entropy ≥ 4.0) or hex ≥ 200 chars (entropy ≥ 3.0); data-URI image/font assets excluded |
| `obf.hex_identifiers` | obfuscation | npm | high | 0.7 | ≥ 20 `_0x[0-9a-f]{4,}` identifiers |
| `obf.char_code_chain` | obfuscation | both | medium | 0.5 | `String.fromCharCode` with ≥ 8 args, spread or `.apply`, or ≥ 10 calls; `"".join(chr(...))`, `map(chr, …)`, ≥ 4 `chr()` concatenated |
| `obf.escape_density` | obfuscation | both | medium | 0.45 | ≥ 40 `\x`/`\u` escapes covering ≥ 10% of the file |
| `obf.string_array_rotation` | obfuscation | npm | high | 0.75 | `arr.push(arr.shift())` / `arr['push'](arr['shift']())` |
| `obf.long_lines` | obfuscation | both | low | 0.3 | lines > 5,000 chars **only together with another indicator** |
| `obf.decode_then_execute` | obfuscation | both | high | 0.85 | decode → execution sink flow (§2) |
| `obf.trojan_source` | obfuscation | both | high | 0.7 | U+202A–U+202E / U+2066–U+2069 anywhere in the file |
| `obf.string_assembly_import` | obfuscation | pypi | medium | 0.55 | `__import__("o" + "s")`, `getattr(x, "sys" + "tem")` |
| `obf.commercial_obfuscator` | obfuscation | pypi | medium | 0.45 | `pyarmor_runtime*` / `pytransform` module or import: "commercial obfuscation hinders review; it is not inherently malicious" |
| `code.minified` | minified_code | both | info | 0.02 | longest line > 1,000 chars and no obfuscation indicator |
| `install.lifecycle_script` | install_script | npm | low | 0.3 | preinstall / install / postinstall / prepare (prepare noted: git/local installs only, ×0.5) |
| `install.network_fetch` | install_script | npm | high | 0.8 | curl, wget, Invoke-WebRequest, iwr, irm, certutil, bitsadmin, DownloadString |
| `install.inline_eval` | install_script | npm | medium | 0.55 | `node -e / --eval / -p / --print` |
| `install.pipe_to_shell` | install_script | npm | high | 0.85 | `\| sh`, `\| bash`, `\| powershell`, `\| node`, `iex` |
| `install.base64_decode` | install_script | npm | high | 0.7 | `base64 -d`, `FromBase64String`, `atob(`, `'base64'`, `certutil -decode` |
| `install.env_token` | install_script | npm | high | 0.7 | `$NPM_TOKEN`, `%GITHUB_TOKEN%`, `$env:AWS_…` (sensitive names) |
| `install.runs_new_file` | install_script | npm | medium | 0.55 | script target (`node x.js`, `sh x.sh`, `./x`) is a newly added file (from the diff) |
| `install.runs_obfuscated_file` | install_script | npm | high | 0.8 | script target has obfuscation indicators |
| `install.node_gyp` | install_script | npm | info | 0.1 | `binding.gyp` without install script (implicit `node-gyp rebuild`) |
| `py.setup.top_level_code` | install_script | pypi | low | 0.2 | setup.py module-level statements other than imports, constants, definitions, `setup()` |
| `py.setup.cmdclass_override` | install_script | pypi | medium | 0.5 | subclass of `*.command.install/develop/egg_info/build_py/build_ext/sdist/…` or `cmdclass={...}` |
| `py.build.in_tree_backend` | install_script | pypi | medium | 0.5 | `[build-system] backend-path` |
| `py.build.unlisted_backend` | install_script | pypi | info | 0.1 | backend not in setuptools / hatchling / flit_core / poetry.core / pdm.backend / maturin / scikit_build_core / mesonpy (and a few others) |
| `py.pth.exec_line` | import_time_execution | pypi | high | 0.75 | `.pth` line starting with `import` |
| `py.sitecustomize` | import_time_execution | pypi | high | 0.75 | `sitecustomize.py` / `usercustomize.py` shipped |
| `py.import_time_side_effect` | import_time_execution | pypi | high | 0.7 | `__init__.py` module-level network call, process, sensitive/bulk env, exec, decode-exec, marshal, credential paths |
| `native.binary_file` | native_binary | both | low | 0.3 | `kind == binary` (ELF/PE/Mach-O/wasm content or NUL bytes) or `.node/.so/.pyd/.dll/.dylib/.exe` |
| `py.bytecode` | compiled_bytecode | pypi | medium | 0.45 | `.pyc` in an sdist or pure wheel |
| `archive.anomaly` | archive_anomaly | both | low (per kind) | 0.3 | Phase 2 archive anomalies; unsafe paths, links, devices → medium |
| `manifest.lifecycle_script_added` | install_script | npm | high | 0.65 | lifecycle script added or changed vs. baseline |
| `manifest.new_dependency` | dependency_change | both | info | 0.1 | new dependency (name and range) |
| `manifest.entry_point_new_file` | entry_point_change | both | medium | 0.45 | main / bin / exports / console_scripts target is a new file (not a moved one) |
| `release.artifact_divergence` | release_artifact | pypi | medium | 0.45 | modules in only the wheel or only the sdist of a release |
| `release.sdist_only` | release_artifact | pypi | medium | 0.45 | sdist-only release when the baseline had wheels |
| `combo.*` | combination | — | high / critical | 0.7–0.95 | §6 |

Matching works on **AST-derived events**: resolved callee names, imported modules, literal values, env member accesses. It never works on substrings of the source text. Only `fallback_scanner.py` uses regular expressions over text.

---

## 4. Obfuscation versus minification

A minified bundle and obfuscated code both have long lines. They differ in the other signals:

| Signal | Minified bundle | Obfuscated code |
|---|---|---|
| Longest line | > 1,000 chars | often > 5,000 |
| String-literal entropy | low | high (or encoded blobs) |
| `_0x` identifiers, rotation, escapes, fromCharCode chains | none | present |
| Decode-then-execute | none | often |

A file whose only signal is long lines is reported once as `code.minified` (info, signal 0.02). `obf.long_lines` is raised only alongside a strong indicator.

**Prose filter.** Docstrings and error messages can reach 4.5 bits/char. A literal of 10 or more whitespace-separated tokens, at least 60% of them plain words, is not counted as a high-entropy literal. This was added after the requests 2.32.3 and flask 3.1.0 checks (§11).

**Snippet sanitization.** Every snippet is a single source line, at most 240 characters.
- ANSI escapes, C0/C1 controls and bidi controls are stripped.
- URLs are reduced to `scheme://host/…`, because query strings can carry tokens.
- Full file contents are never stored.

---

## 5. Diff semantics

**File level** (by sha256):
- added, removed and modified files;
- renamed files (same sha256, new path);
- total size delta;
- new binary files;
- new files with high-entropy literals or obfuscation indicators.

Lists are capped at 50, and the counts are exact.

**Capability fingerprint:** `(category, rule_id, api[|host|reference|command|anomaly], normalized relative path)`. Literal hits include the host, so a new host in the same file counts as introduced.

| Status | Meaning | `introduced` |
|---|---|---|
| `introduced` | fingerprint absent from the baseline | `true` |
| `pre_existing` | fingerprint present in the baseline | `false` |
| `pre_existing_moved` | same `(category, rule, api)` in the baseline under another path whose content is ≥ 80% similar (`difflib.SequenceMatcher` over lines for files ≤ 200 KB, token-set Jaccard above; same sha256 = 1.0) | `false` |
| `no_baseline` | no baseline profile (`first_release`, `installed_not_in_registry`, `history_unavailable`, or baseline sources unreadable) | `null` |
| removed | baseline fingerprints with no installed match (`diff_summary.removed_capabilities`, capped at 50) | — |

**Without a baseline** nothing is called new:
- Titles read "… present in X (no baseline version to compare)".
- `introduced` is `null`.
- `baseline_version` is `null`.
- The result status is `baseline_unavailable`.

**Manifest diff:**
- npm: lifecycle scripts added or changed, dependencies added (dependencies / optional / peer: name and range) and removed.
- PyPI: Requires-Dist added and removed.
- Entry points (`main`, `module`, `bin`, `exports`, `console_scripts`) that now point to a newly added file. A target whose content matches a baseline entry point (≥ 0.8) is listed in `moved_targets` instead.
- npm lifecycle targets that are new files (`install.runs_new_file`).

**PyPI release checks:**
- **Divergence:** modules present in only the wheel or only the sdist of the installed release. These sdist paths are excluded:
  - the `src/` prefix is stripped before comparing;
  - tests, docs and examples;
  - `setup.py`, `conftest.py`;
  - metadata;
  - top-level sdist files.
  If the baseline release diverges the same way, the finding is `pre_existing`.
- **sdist-only:** the installed release has no wheel while the baseline had one. Combined with a changed `setup.py` sha256, it is the `combo.sdist_only_setup_change` pattern.
- Native binaries count only when **new** or inside an **sdist / pure (`none-any`) wheel** (`unexpected_binary` ×1.6). A pre-existing binary in a platform wheel gets `platform_wheel_binary` ×0.2.

---

## 6. False-positive strategy

Every modifier is multiplicative and recorded in `evidence.data.modifiers` as `{id, factor, reason}`. The factors are in `context_profiles.json`, next to the purpose profiles, so all of it is reviewable data rather than code.

| Modifier | Factor | When |
|---|---|---|
| `pre_existing` | ×0.25 | fingerprint in the baseline (combinations: ×0.6) |
| `pre_existing_moved` | ×0.3 | moved file, ≥ 80% similar |
| `test_path` | ×0.3 | path segment in test, tests, `__tests__`, spec, example(s), docs, benchmark(s), fixtures, … or `*.test.js` / `*.spec.ts`; **not** applied to introduced behavior in an entry point or install target |
| `declared_purpose` | ×0.4 (×0.5 native) | package name in a profile, or a profile keyword in the description, keywords or name. **Never applied to high/critical base rules** (bulk/sensitive env, shell downloads, deleting the home directory) |
| `entry_point` | ×1.15 | introduced or no-baseline behavior in main / bin / exports / console_scripts |
| `install_time` | ×1.3 | behavior in a lifecycle target, `setup.py` or `.pth` |
| `prepare_only` | ×0.5 | npm `prepare` |
| `platform_wheel_binary` / `unexpected_binary` | ×0.2 / ×1.6 | PyPI binaries (§5) |
| `no_target_capabilities` | ×0.2 | a new entry point whose file has no flagged capabilities (new API, not new behavior) |
| `compiled_package` | ×0.3 | a **new** binary in a platform artifact when the baseline already ships native binaries (a new extension module, e.g. pandas `_ujson.so`); never for sdists / pure wheels |
| `documentation_text` | ×0.1 | URL / IP / credential path literal in a Python docstring, bare string statement or doc-named value (`__doc__`, `_shared_docs`, …) |
| `message_text` | ×0.2 | the same literals in a warning, log or exception message (`warnings.warn`, `logger.*`, `*Error(...)`) |
| `own_namespace` | ×0.3 | `env.read` / `env.read_benign` of a variable named after the package (`PANDAS_FUTURE` in pandas); never `env.read_sensitive` |

**Documentation, expected functionality and executable code (ANALYZER_VERSION 1.2.0).** Found on pandas 3.1.0, which scored 0.49 (medium) on edited docstrings, documentation links and a renamed extension module:
- Python literals carry a text context (`text_contexts()` in `python/py_capability_extractor.py`): `documentation`, `message` or none (code). Documentation and messages are never checked for high entropy (they are still checked for encoded blobs and bidi characters), and their URLs get the modifiers above.
- A file that passes `__doc__` or a doc-named value to `exec` / `eval` / `compile` or a decoder (`*loads`, `*decode`, `*decompress`, `b64decode`, `fromhex`, `unhexlify`) gets no text contexts at all, so hiding a payload in a docstring does not make it documentation.
- `"".join(chr(...))` is not a character-code chain when its only loops run over `range()` with no indexing and no integer table (`chr(ord("a") + i % 26)`, generated test data). Integer tables, `codes[i]`, XOR over a string and `map(chr, data)` still are.

**Severity** moves with the combined factor:
- at most 0.3: two levels down;
- at most 0.6: one level down;
- at least 1.25: one level up (capped at high unless the rule's base is critical).

**Confidence:**
- starts from the extractor's confidence (0.9 for AST, 0.6 when the file has more than 30% ERROR nodes, at most 0.5 for regex fallback);
- ×0.8 without a baseline.

**Combination patterns** are added as their own findings (category `combination`, `evidence.data.label = "combination pattern"`). They can never drop below **medium** severity and signal 0.4.

| Pattern | Condition |
|---|---|
| `combo.network_with_secrets` (high, 0.85) | introduced or no-baseline network access (call, global, IP, or module) **and** sensitive/bulk env or credential path, same file |
| `combo.decode_execute` (high, 0.85) | any decode-then-execute flow |
| `combo.install_runs_obfuscated_new_file` (critical, 0.95) | `install.runs_new_file` whose target is obfuscated or has dynamic code execution |
| `combo.install_time_network` (high, 0.8) | network or process calls in an install target (lifecycle target, `setup.py`, `.pth`) |
| `combo.import_time_exfiltration` (high, 0.85) | `__init__.py` module-level network call + sensitive/bulk env |
| `combo.sdist_only_setup_change` (high, 0.7) | §5 |

**Profiles** (`context_profiles.json`):
- npm: `http_client`, `cli_build_tool`, `filesystem_tool`, `configuration_loader`, `template_or_code_tool`, `native_addon`.
- PyPI: `py_http_client` (requests, httpx, urllib3, …), `py_process_tool` (sh, plumbum, invoke, …), `py_build_tool` (setuptools, wheel, cython, …), `py_test_framework`, `py_code_tool`.

Keyword matching is deliberately simple and visible. A malicious package can describe itself as an "http client" to get its network findings reduced. For that reason the high-severity forms are never reduced, and combinations keep their medium floor.

---

## 7. Result contract (`BehavioralResult`)

| Field | Meaning |
|---|---|
| `status` | `analyzed` · `baseline_unavailable` · `source_unavailable` · `timeout` · `error` |
| `findings` | `Finding` objects (`engine: behavioral`, `category`, `severity`, `signal_strength`, `confidence`, `introduced`, `baseline_version`, `ecosystem`, evidence with `file`, `line`, `column`, `snippet`, `data.rule_id`, `data.modifiers`, `data.introduced_status`, `recommendations`, `limitations`) |
| `diff_summary` | file diff, capability status counts, removed capabilities, manifest diff |
| `capability_summary` | per category: `introduced`, `pre_existing` (incl. moved), `no_baseline`, `total` |
| `package_signal` | 0–1, noisy-OR `1 − Π(1 − signal × confidence)` over introduced or no-baseline findings, using the **strongest finding per category** plus every combination, so many weak hits of one kind do not add up to certainty |
| `confidence` | 0.9 × (1 − 0.5 × parse_error_ratio) × 0.85 if any regex fallback × 0.7 without baseline × 0.9 if files were skipped × 0.95 if findings were truncated |
| `limitations` | skipped files, regex fallback, no baseline, truncation |
| `analyzer_version` | `ANALYZER_VERSION` (`1.2.0`) |
| `stats` | files parsed / fallback / skipped by reason, declaration / stub files, bytes parsed, parse error ratio, hits |

**Recommendations** are concrete:
- "Review `lib/x.js` lines 10-24 …"
- "Pin `<name>` to `<baseline>` until this change is reviewed."
- "Compare the release with the upstream repository tag …"
- `--ignore-scripts` for npm install-script findings.
- `--only-binary :all:` and inspecting setup.py / `.pth` for PyPI.
- Credential rotation for high env/credential/combination findings.

---

## 8. Execution, timeouts and cache

- **Process isolation.** `analyze_payload(payload)` is a top-level function that receives plain dicts of strings: files, text, anomalies, `package.json`. It runs in `ProcessPoolExecutor(mp_context=spawn)`.
  - At most `max_workers` packages (default `min(4, CPU count)`) are in flight, so a package's timer starts when it actually starts running.
  - One worker holds one package's text at a time.
- **Timeout** (engine default 20 s per package; the scan pipeline passes `PER_PACKAGE_TIMEOUT_SECONDS` = 90 s, so large packages such as pandas finish).
  - The package becomes `timeout`.
  - The pool's processes are killed, because a running task cannot be cancelled.
  - Packages that were running alongside it are re-queued on a fresh pool, and the scan continues.
- **Crash.** A crashed worker (`BrokenProcessPool`) gives each affected package one retry, then `error`.
- **Stage budget.** The behavioral stage has a 180 s budget; anything left is `timeout` with "budget_exceeded" or "cancelled".
- **Windows.** The spawn context re-imports the parent's `__main__` module in each worker, so any script that runs the pool must keep its work under `if __name__ == "__main__":`. `cli.py`, uvicorn and pytest all do.
- **Cache.** Results are stored in the Phase 2 `analysis` table (`AcquisitionCache.put_analysis`).
  - The key is `behavioral@<ANALYZER_VERSION>:<installed integrities>|<baseline integrities>` (sha512 SRIs).
  - Bumping `ANALYZER_VERSION` invalidates every entry.
  - A cache hit returns the identical stored result; `duration_seconds` is the original analysis time.
  - Only `analyzed` and `baseline_unavailable` results are cached.
- **Inline mode** (`isolation="inline"`) runs in the calling process without a timeout. Tests and `--isolation inline` use it.

---

## 9. Orchestrator integration

- Stage `behavioral` is optional. It `depends_on` `package_acquisition` and runs before `aggregate`.
- It analyzes every deep-scan target's `SourcePair` from `ctx.outputs["package_acquisition"]["sources"]`.
- `result.engines.behavioral = {status, ecosystems, detail, coverage}`. The coverage fields are:

  | Field | Meaning |
  |---|---|
  | `targets`, `analyzed`, `baseline_unavailable`, `source_unavailable`, `timed_out`, `errors`, `cached` | package counts |
  | `budget_seconds`, `per_package_timeout_seconds`, `duration_seconds`, `average_package_seconds` | timings |
  | `findings`, `findings_by_severity`, `introduced_findings` | finding counts |
  | `packages[]` | one `BehavioralResult` per package without its findings; `finding_ids` point into the top-level `findings` list |

- `result.findings` now holds the integrity findings and the behavioral findings.
- `schema_version` is `2.0-phase3`. Pydantic models: `BehavioralCoverage`, `BehavioralPackageResult`, `BehavioralCategoryCount` in `backend/schemas_v2.py`.
- Health: `/api/v1/health` reports `behavioral` as `ready`, or `unavailable` if tree-sitter fails to import. If the engine cannot be built, the stage is `unavailable` and the scan still completes.
- `/api/v1/scan` is unchanged.

---

## 10. CLI

```powershell
python -m ml_engines.behavioral.cli diff express 4.19.2 --baseline 4.18.2
python -m ml_engines.behavioral.cli diff requests 2.32.3 --ecosystem pypi --json
python -m ml_engines.behavioral.cli diff lodash 4.17.21 --offline          # cache only
python -m ml_engines.behavioral.cli files evil-1.0.1.tgz --baseline-archive evil-1.0.0.tgz --name evil --version 1.0.1
```

- `diff` goes through the Phase 2 acquisition layer, so the registry fetch, integrity check and cache all apply.
- `files` analyzes local archives offline, using `snapshot_from_tarball_bytes`.
- `--all` also shows info findings.

---

## 11. Measured results

### Synthetic scenarios (all pass)

npm (`ml_engines/behavioral/tests/test_behavioral_engine.py`, fixtures `tests/fixtures/npm_*.txt`):

| Scenario | Result |
|---|---|
| (a) benign patch | 0 introduced findings, signal 0.0 |
| (b) `https.request` to a hardcoded IP + `JSON.stringify(process.env)`, same file | introduced network + env + `combo.network_with_secrets` (high), signal 0.97 |
| (c) postinstall `node setup.js`, new obfuscated decode-then-eval `setup.js` | install_script + obfuscation + dynamic_code_execution + `combo.install_runs_obfuscated_new_file` (critical) |
| (d) child_process already in baseline CLI | pre_existing, info, signal 0.0 |
| (e) file moved with the same capability | pre_existing_moved (similarity ≥ 0.8); moved `main` target is not "new" |
| (f) minified bundle | one `code.minified` info finding, no obfuscation |
| (g) capability only under `test/` | info (test_path ×0.3) |
| (h) `fs.rmSync` on `os.homedir()` | filesystem_destructive, high, line 5 |
| (i) `const { exec: run } = require('child_process'); run()` | `child_process.exec`, line 2 |
| (j) `require(variable)` | `js.dyn.require` with the dynamic-name limitation |
| (k) unparseable file | regex fallback, finding confidence ≤ 0.5, package confidence < 0.6 |
| (l) no baseline | `introduced=None`, no title says "new" or "introduced" |
| (m) bidi characters in a literal | `obf.trojan_source`, high; snippet stripped of the characters |
| (n) cache | a hit is identical; bumping `ANALYZER_VERSION` misses |

Python (`tests/test_python_behavioral.py`, fixtures `tests/fixtures/py_*.txt`):

| Scenario | Result |
|---|---|
| benign patch | no introduced findings |
| `requests.post(..., json=dict(os.environ))` at `__init__` module level | bulk env + `py.import_time_side_effect` + `combo.network_with_secrets` |
| setup.py `cmdclass` install override running curl | cmdclass override + `py.proc.shell_download` + `combo.install_time_network` |
| new `.pth` with an import line | `py.pth.exec_line`, high |
| `exec(base64.b64decode(...))` | decode-then-execute + combination |
| `marshal.loads` of an embedded blob | high |
| pre-existing subprocess in a CLI | info |
| `.pyd` in a platform wheel (pre-existing) vs a new `.so` in a pure wheel | info vs medium |
| Python 2 file | regex fallback |
| wheel-only module | `release.artifact_divergence` |
| sdist-only release with a changed setup.py | `release.sdist_only` + combination |

### Benign upgrades (live registries, `tests/test_behavioral_network.py`, 2026-10-28)

| Upgrade | Signal | Findings above info |
|---|---|---|
| lodash 4.17.20 → 4.17.21 | 0.0 | none |
| express 4.18.2 → 4.19.2 | 0.0 | none |
| requests 2.31.0 → 2.32.3 | 0.35 | **false positive (low):** introduced `importlib.import_module(name)` in `requests/compat.py:24` (legitimate chardet / charset_normalizer selection). Pre-existing (low): `exec` and `os.system` in `setup.py` |
| flask 3.0.3 → 3.1.0 | 0.0 | pre-existing (low): `sorted(os.environ)` in `flask/config.py:154` (`from_prefixed_env`) |

**Before the prose filter (§4)**, two more false positives were found and fixed:
- requests 2.32.3 had a **medium** `obf.high_entropy_literal` on a deprecation message in `requests/adapters.py:509` (4.73 bits/char).
- flask 3.1.0 had a **medium** one on a docstring in `flask/wrappers.py:94` (4.55 bits/char).

The requests signal was 0.58 and the flask signal 0.36 before the fix. `test_prose_is_not_a_high_entropy_literal` keeps the requests message as a regression case.

### dependency_test scan and performance

This was a full `/api/v2` scan of `dependency_test/package-lock.json` on Windows 11 with Python 3.12:
- online, starting from a fresh cache directory;
- 4 pool workers;
- 2026-10-28;
- run twice, cold and warm.

The two cold runs differ because the machine's load varied.

| | Cold run 1 | Cold run 2 | Warm (cached) |
|---|---|---|---|
| Behavioral stage time | 4.14 s | 5.61 s | 0.03 s |
| Average analysis time per package (worker) | 0.141 s | 0.195 s | — (50/50 cache hits) |
| Slowest packages | lodash 2.9 s, axios 2.6 s | lodash 4.3 s, axios 3.8 s | — |
| Whole scan (incl. acquisition, typosquat) | 24.5 s | 18.2 s | 1.8–2.4 s |

**Coverage:**
- 50 targets: 49 `analyzed` and 1 `baseline_unavailable` (a first release).
- 0 `source_unavailable`, 0 timed out, 0 errors.
- `legacy_scan` equals the `/api/v1/scan` response.
- 30 packages were beyond the deep-scan limit of 50 and were not analyzed (Phase 2 `not_selected`).

**Findings:** 34, of which 8 are introduced. 31 are info and 3 are low. **No medium, high or critical finding was raised for this benign project.** The findings above info were all checked by hand and are false positives in the sense that the behavior is legitimate:
- depd 2.0.0 (baseline 1.1.2): introduced `new Function` in `index.js:425` (low). depd builds deprecation wrappers this way.
- debug 4.4.3: pre-existing `Object.keys(process.env)` in `src/node.js:124` (low). It reads its `DEBUG_*` settings.
- safer-buffer 2.1.2: pre-existing `process.binding` in `safer.js:61` (low).

**Fixed during this run:** the first run reported 4 **medium** "new entry point to a new file" findings (es-errors 1.3.0, gopd 1.2.0, math-intrinsics 1.1.0, media-typer 1.1.1). These were new `exports` files without any flagged capability, i.e. new API. The `no_target_capabilities` modifier (×0.2) now reports such entry points as info. A new entry point whose file *has* capabilities stays medium.

**Baseline ordering:** media-typer 1.1.1 got baseline 2.0.0, which is the Phase 2 publish-time ordering limitation (a backport published after 2.0.0).

Reproduce:

```powershell
set SUPPLYGUARD_OFFLINE=0
python -m pytest -m network ml_engines\behavioral   # with SUPPLYGUARD_RUN_NETWORK_TESTS=1
```

---

## 12. Limitations

- **No data flow across files.**
  - Taint and alias tracking are per file. Taint is per scope, while aliases are file-wide and ignore shadowing.
  - A token read in one module and sent from another is two separate findings without a combination.
  - Within a file, a combination means co-occurrence, not proven data flow.
- **Dynamic constructs.** Static analysis cannot see these:
  - computed module names (`require(x)` is flagged, not resolved);
  - `obj[computed]()` calls;
  - code downloaded at run time;
  - eval'd strings;
  - reflection (`getattr` with non-literal names);
  - monkey-patching.
- **Bundled code.** Webpack/esbuild bundles inline their dependencies.
  - Capabilities of bundled third-party code are attributed to the bundle file.
  - A rebuilt bundle changes wholesale, so a new bundle can report introduced behavior that really comes from an upgraded inner dependency.
- **TypeScript-only packages shipping compiled JS.** The compiled `dist/*.js` is what runs, and that is analyzed. Sources under `src/*.ts` are analyzed as well, so a capability can appear twice. `.d.ts` files are skipped.
- **Non-registry sources.** git, `file:`, `link:` and http tarballs are not fetched by Phase 2 (`source_unsupported`), so they get `source_unavailable`. Private registries are not supported either.
- **Python specifics.**
  - Python 2 code falls back to regexes.
  - C extension source and binaries are not analyzed beyond presence.
  - Only the preferred wheel plus the sdist build files are analyzed. Other platform wheels are not.
  - `setup.cfg` and dynamic metadata are not interpreted.
- **Heuristics.** Entropy, prose and minification thresholds are tuned on a small set of packages. Declared-purpose matching uses package metadata, which an attacker controls.
- **Timeouts.** A timed-out package is reported, not analyzed. Since the tree-sitter cancellation hook is unusable on Windows (§1), a pathological file costs up to the per-package timeout.
- **Baselines** come from Phase 2 (`previous_published`). For packages maintaining several major lines, the baseline can be a backport from another line.
