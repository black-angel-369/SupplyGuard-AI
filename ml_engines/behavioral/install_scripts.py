"""
npm lifecycle scripts and entry points (package.json).

npm runs preinstall, install and postinstall when a package is
installed from the registry. prepare runs only for git and local
(directory/tarball) installs, so it is reported with a note and a
lower signal. A binding.gyp without an install script makes npm run
"node-gyp rebuild" implicitly; that is reported as info.

Each command is tokenized with shlex (POSIX mode, punctuation-aware so
&&, || ; and | split commands; falls back to whitespace splitting on
unbalanced quotes) and checked for:

    install.network_fetch     curl, wget, Invoke-WebRequest, iwr, irm, certutil, bitsadmin
    install.inline_eval       node -e / --eval / -p / --print
    install.pipe_to_shell     | sh, | bash, | powershell, | iex, ...
    install.base64_decode     base64 -d, FromBase64String, atob, Buffer.from(.., 'base64')
    install.env_token         $NPM_TOKEN, %GITHUB_TOKEN%, $env:AWS_SECRET_ACCESS_KEY, ...
    install.runs_obfuscated_file  the script runs a file with obfuscation indicators

The files a script runs (node x.js, sh x.sh, ./x, python x.py) are
returned as install targets; package_diff.py reports
install.runs_new_file when such a target is new in this version.

The commands are only read, never run.
"""

import posixpath
import re
import shlex

from ml_engines.behavioral import capability_rules as rules
from ml_engines.behavioral.models import CapabilityHit, sanitize_snippet


LIFECYCLE_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")

INSTALL_TIME_SCRIPTS = ("preinstall", "install", "postinstall")

FETCHERS = {"curl", "wget", "invoke-webrequest", "iwr", "invoke-restmethod", "irm", "certutil", "bitsadmin",
            "start-bitstransfer"}

SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "powershell", "powershell.exe", "pwsh", "iex",
          "invoke-expression", "cmd", "cmd.exe", "python", "python3", "node", "perl", "ruby"}

INTERPRETERS = {"node", "nodejs", "sh", "bash", "zsh", "python", "python3", "perl", "ruby", "deno", "bun",
                "ts-node", "tsx"}

EVAL_FLAGS = {"-e", "--eval", "-p", "--print", "-pe"}

BASE64_PATTERN = re.compile(
    r"(?i)\bbase64\s+(?:-d|--decode|-D)\b|frombase64string|\batob\s*\(|['\"]base64['\"]|\bb64decode\b|certutil\s+-decode"
)

ENV_REFERENCE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?|%([A-Za-z_][A-Za-z0-9_]*)%|\$env:([A-Za-z_][A-Za-z0-9_]*)", re.I)

SCRIPT_EXTENSIONS = (".js", ".cjs", ".mjs", ".sh", ".py", ".ts", ".ps1", ".bat", ".cmd")


def tokenize(command: str) -> list:

    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        return list(lexer)
    except ValueError:
        return command.split()


def split_commands(tokens: list) -> list:
    """
    [(tokens, piped_from_previous)] split on && || ; | &.
    """

    commands, current, piped = [], [], False

    for token in tokens:

        if token and set(token) <= set("&|;"):
            if current:
                commands.append((current, piped))
            current = []
            piped = token == "|"
            continue

        current.append(token)

    if current:
        commands.append((current, piped))

    return commands


def resolve_file(snapshot, target: str) -> str | None:
    """
    The archive path a script target refers to, if it exists.
    """

    target = target.strip().strip("'\"")

    if not target or target.startswith("-") or "://" in target:
        return None

    normalized = posixpath.normpath(target.replace("\\", "/")).lstrip("/")

    if normalized.startswith("./"):
        normalized = normalized[2:]

    for candidate in (normalized, normalized + ".js", normalized + ".cjs", posixpath.join(normalized, "index.js")):
        if candidate in snapshot.files:
            return candidate

    return None


def run_targets(snapshot, commands) -> list:
    """
    Package files the commands execute.
    """

    targets = []

    for tokens, _ in commands:

        if not tokens:
            continue

        program = posixpath.basename(tokens[0].lower())

        if program in INTERPRETERS:
            for token in tokens[1:]:

                if token.startswith("-"):
                    continue

                found = resolve_file(snapshot, token)

                if found:
                    targets.append(found)
                break

        elif tokens[0].startswith("./") or tokens[0].lower().endswith(SCRIPT_EXTENSIONS):
            found = resolve_file(snapshot, tokens[0])

            if found:
                targets.append(found)

    return targets


def manifest_line(snapshot, key: str) -> int | None:
    """
    Line of "key": in package.json, or None.
    """

    text = snapshot.text.get("package.json")

    if text is None:
        return None

    pattern = re.compile(r'"' + re.escape(key) + r'"\s*:')

    for number, line in enumerate(text.splitlines(), 1):
        if pattern.search(line):
            return number

    return None


def analyze_command(name: str, command: str, snapshot, obfuscated: set) -> tuple:
    """
    (flags [(rule_id, api, data)], targets) of one lifecycle script.
    """

    tokens = tokenize(command)
    commands = split_commands(tokens)
    lowered = [token.lower() for token in tokens]
    flags = []

    fetchers = sorted({posixpath.basename(token) for token in lowered} & FETCHERS)

    if fetchers or re.search(r"(?i)\b(?:invoke-webrequest|downloadstring|downloadfile|net\.webclient)\b", command):
        flags.append(("install.network_fetch", fetchers[0] if fetchers else "download", {"tools": fetchers}))

    for tokens_of_command, piped in commands:

        program = posixpath.basename(tokens_of_command[0].lower()) if tokens_of_command else ""

        if program in ("node", "nodejs") and any(token in EVAL_FLAGS for token in tokens_of_command[1:]):
            flags.append(("install.inline_eval", "node -e", {}))

        if piped and program in SHELLS:
            flags.append(("install.pipe_to_shell", f"| {program}", {}))

    if re.search(r"(?i)\|\s*iex\b|invoke-expression|\biex\s*\(", command) and not any(
        flag[0] == "install.pipe_to_shell" for flag in flags
    ):
        flags.append(("install.pipe_to_shell", "iex", {}))

    if BASE64_PATTERN.search(command):
        flags.append(("install.base64_decode", "base64", {}))

    tokens_found = sorted({
        next(group for group in match.groups() if group)
        for match in ENV_REFERENCE.finditer(command)
        if rules.classify_env_name(next(group for group in match.groups() if group)) == "sensitive"
    })

    if tokens_found:
        flags.append(("install.env_token", "environment", {"variables": tokens_found}))

    targets = run_targets(snapshot, commands)

    for target in targets:
        if target in obfuscated:
            flags.append(("install.runs_obfuscated_file", target, {"target": target}))

    return flags, targets


def analyze(snapshot, obfuscated: set) -> tuple:
    """
    (hits, install_targets) for an npm snapshot.
    """

    manifest = snapshot.package_json or {}
    scripts = manifest.get("scripts") if isinstance(manifest.get("scripts"), dict) else {}
    hits = []
    install_targets = []

    for name in LIFECYCLE_SCRIPTS:

        command = scripts.get(name)

        if not isinstance(command, str) or not command.strip():
            continue

        line = manifest_line(snapshot, name)
        snippet = sanitize_snippet(f'"{name}": "{command[:200]}"')
        prepare_only = name == "prepare"
        base = {"script": name, "prepare_only": prepare_only}

        if prepare_only:
            base["note"] = "prepare runs only for git or local installs, not for registry installs"

        hits.append(CapabilityHit(
            rule_id="install.lifecycle_script", category="install_script", api=name, file="package.json",
            line=line, snippet=snippet, source="manifest", confidence=0.95, data=dict(base),
        ))

        flags, targets = analyze_command(name, command, snapshot, obfuscated)

        if not prepare_only:
            install_targets.extend(targets)

        for rule_id, api, data in flags:
            hits.append(CapabilityHit(
                rule_id=rule_id, category="install_script", api=api, file="package.json", line=line,
                snippet=snippet, source="manifest", confidence=0.9, data={**base, **data, "targets": targets},
            ))

    has_install = any(isinstance(scripts.get(name), str) for name in ("preinstall", "install"))

    if "binding.gyp" in snapshot.files and not has_install:
        hits.append(CapabilityHit(
            rule_id="install.node_gyp", category="install_script", api="node-gyp rebuild", file="binding.gyp",
            source="manifest", confidence=0.9,
            data={"note": "npm runs node-gyp rebuild implicitly when binding.gyp exists"},
        ))
        install_targets.append("binding.gyp")

    return hits, sorted(set(install_targets))


def export_targets(value) -> list:

    if isinstance(value, str):
        return [value]

    if isinstance(value, dict):
        return [target for item in value.values() for target in export_targets(item)]

    if isinstance(value, list):
        return [target for item in value for target in export_targets(item)]

    return []


def npm_entry_points(snapshot) -> list:
    """
    Files named by main, module, bin and exports that exist.
    """

    manifest = snapshot.package_json or {}
    candidates = []

    for key in ("main", "module"):
        if isinstance(manifest.get(key), str):
            candidates.append(manifest[key])

    if "main" not in manifest:
        candidates.append("index.js")

    candidates.extend(export_targets(manifest.get("bin")))
    candidates.extend(export_targets(manifest.get("exports")))

    found = {resolve_file(snapshot, candidate) for candidate in candidates if "*" not in candidate}

    return sorted(path for path in found if path)
