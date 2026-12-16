"""
Declarative capability rule table of the behavioral engine.

Every rule has an id, a category, a description, a match spec, a base
severity, a base signal strength (0-1) and the context modifiers that
may adjust it (context_filter.py). The language extractors
(capability_extractor.py for JavaScript/TypeScript,
python/py_capability_extractor.py for Python) turn syntax trees into
normalized events; match_event() matches those events against this
table. Matching is on AST-derived events (resolved callee names,
imported modules, literal values), never on raw substrings; only
fallback_scanner.py uses regular expressions over text.

Event shapes (dicts produced by the extractors):

    {"type": "import", "name": <module>}
    {"type": "call", "name": <qualified callee>, "args": [ArgInfo]}
    {"type": "new", "name": <qualified constructor>, "args": [ArgInfo]}
    {"type": "env", "name": <variable or None>, "bulk": bool}
    {"type": "string", "value": <literal text>}
    {"type": "global", "name": <global identifier>}

ArgInfo: {"kind": "string"|"template"|"number"|"identifier"|"other",
"value": str|None, "qualified": str|None, "sensitive_path": bool,
"contains_decode": bool, "mode": str|None}

Rules whose match type is "metric", "manifest", "archive", "file" or
"combination" are evaluated by obfuscation.py, install_scripts.py,
package_diff.py, the Python install-vector module and
context_filter.py; they are listed here so the catalogue is complete
and every finding refers to a documented rule id.
"""

import re
from dataclasses import dataclass, field


SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]

# Modifiers context_filter.py may apply (see BEHAVIORAL_ENGINE.md).
ALL_MODIFIERS = ("test_path", "declared_purpose", "pre_existing", "entry_point", "install_time")


@dataclass(frozen=True)
class Rule:

    id: str
    category: str
    description: str
    match: dict
    base_severity: str
    base_signal: float
    ecosystems: tuple = ("npm", "pypi")
    modifiers: tuple = ALL_MODIFIERS
    limitations: tuple = ()


# ============================================================
# SHARED LITERAL PATTERNS
# ============================================================

SHELL_FETCH = re.compile(
    r"(?i)(?:^|[\s;|&(`'\"])(?:curl|wget|powershell(?:\.exe)?|pwsh|invoke-webrequest|iwr|"
    r"invoke-restmethod|irm|certutil|bitsadmin|nc|ncat|netcat)(?=$|[\s;|&)`'\"])"
    r"|bash\s+-c|sh\s+-c|/dev/tcp/"
)

# Anywhere in the literal ("curl https://host/x | sh" included).
URL_LITERAL = re.compile(r"(?<![\w.+-])(https?|wss?|ftp)://([^/\s:?#'\"`<>\\]+)", re.IGNORECASE)

IPV4_LITERAL = re.compile(
    r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])"
)

BARE_IPV4 = re.compile(
    r"((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?::\d{1,5})?"
)

# IPs that are never an external endpoint (loopback, unspecified,
# broadcast, version-like strings are filtered by the extractor).
NON_EXTERNAL_IPS = re.compile(r"^(?:127\.|0\.0\.0\.0$|255\.255\.255\.255$|10\.|192\.168\.|169\.254\.)")

URL_HOST_EXCLUDED = re.compile(
    r"(?i)^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|example\.(?:com|org|net)|[^.]+\.example\.(?:com|org)|"
    r"www\.w3\.org|schemas\.[a-z.]+|json-schema\.org|github\.com|www\.apache\.org|opensource\.org|"
    r"spdx\.org|nodejs\.org|developer\.mozilla\.org|semver\.org|docs\.python\.org|peps\.python\.org|"
    r"tools\.ietf\.org|datatracker\.ietf\.org|www\.ietf\.org|unicode\.org|www\.unicode\.org)$"
)

CREDENTIAL_PATH = re.compile(
    r"(?i)(?:^|[\\/'\"\s~.])(?:"
    r"\.npmrc|\.yarnrc|\.pypirc|\.netrc|_netrc|pip\.conf|pip\.ini|\.ssh(?:[\\/]|$)|id_rsa|id_ed25519|id_ecdsa|"
    r"\.aws[\\/]credentials|\.aws(?:[\\/]|$)|\.gitconfig|\.git-credentials|\.docker[\\/]config\.json|"
    r"\.kube[\\/]config|\.azure(?:[\\/]|$)|\.config[\\/]gcloud|"
    r"login data|local state|cookies$|[\\/]cookies|\bkeychain|"
    r"wallet\.dat|electrum|exodus|metamask|phantom|nkbihfbeogaeaoehlefnkodbefgpgknn|"
    r"/etc/passwd|/etc/shadow)"
)

# Sensitive environment variable names (JS and Python).
SENSITIVE_ENV = re.compile(
    r"^(?:NPM_TOKEN|NODE_AUTH_TOKEN|NPM_CONFIG__AUTH|NPM_CONFIG_TOKEN|GITHUB_TOKEN|GH_TOKEN|GITLAB_TOKEN|"
    r"CI_JOB_TOKEN|CIRCLE_TOKEN|TRAVIS_TOKEN|BUILDKITE_AGENT_ACCESS_TOKEN|ACTIONS_RUNTIME_TOKEN|"
    r"ACTIONS_ID_TOKEN_REQUEST_TOKEN|BITBUCKET_TOKEN|PYPI_TOKEN|PYPI_API_TOKEN|TWINE_PASSWORD|TWINE_USERNAME|"
    r"GOOGLE_APPLICATION_CREDENTIALS|DOCKER_PASSWORD|DOCKER_AUTH_CONFIG|HEROKU_API_KEY|SLACK_TOKEN|"
    r"(?:AWS|AZURE|GCP|GOOGLE|ARM)_[A-Z0-9_]+|[A-Z0-9_]*_(?:SECRET|KEY|PASSWORD|PASSWD|TOKEN|CREDENTIALS?)|"
    r"[A-Z0-9_]*SECRET[A-Z0-9_]*|[A-Z0-9_]*PASSWORD[A-Z0-9_]*)$"
)

# Plain configuration reads: info only.
BENIGN_ENV = re.compile(
    r"^(?:NODE_ENV|DEBUG|NODE_DEBUG|BABEL_ENV|FORCE_COLOR|NO_COLOR|TERM|COLORTERM|CI|TZ|LANG|LC_ALL|"
    r"NODE_OPTIONS|NODE_PATH|PATH|PATHEXT|SHELL|COMSPEC|TMPDIR|TEMP|TMP|PWD|OSTYPE|"
    r"npm_config_[a-z_]+|npm_lifecycle_event|npm_package_[a-z_]+|npm_execpath|npm_node_execpath|"
    r"PYTHONPATH|PYTHONHASHSEED|PYTHONIOENCODING|PYTHONUTF8|VIRTUAL_ENV|COLUMNS|LINES|"
    r"[A-Z0-9]+_(?:DEBUG|VERBOSE|LOG_LEVEL|LOGLEVEL|COLOR|COLORS))$"
)

# Commercial obfuscator runtimes (Python).
PYARMOR_MODULE = re.compile(r"^(?:pyarmor_runtime(?:_\d+)?|pytransform\d*)(?:\.|$)")


def classify_env_name(name: str | None) -> str:
    """
    "sensitive", "benign" or "other" (None = computed name).
    """

    if name is None:
        return "other"

    if SENSITIVE_ENV.match(name):
        return "sensitive"

    if BENIGN_ENV.match(name):
        return "benign"

    return "other"


def literal_host(value: str) -> str | None:
    """
    Host of a URL literal or an external-looking IPv4 literal, or None.
    """

    url = URL_LITERAL.search(value) if len(value) <= 2000 else None

    if url:
        host = url.group(2).lower().rsplit("@", 1)[-1]

        if URL_HOST_EXCLUDED.match(host) or NON_EXTERNAL_IPS.match(host):
            return None

        return host

    # A bare address ("1.2.3.4" or "1.2.3.4:8080"); version strings
    # like "1.2.3" have only three parts and never match.
    ip = BARE_IPV4.fullmatch(value.strip()) if len(value) <= 32 else None

    if ip and not NON_EXTERNAL_IPS.match(ip.group(1)):
        return ip.group(1)

    return None


# ============================================================
# ARGUMENT PREDICATES
# ============================================================

def literal_kinds(arg) -> bool:
    return arg["kind"] in ("string", "template_plain")


PREDICATES = {
    "first_arg_not_literal": lambda args: bool(args) and not literal_kinds(args[0]),
    "first_arg_literal_string": lambda args: bool(args) and arg_string(args[0]) is not None,
    "shell_fetch_literal": lambda args: any(
        (value := arg_string(arg)) is not None and SHELL_FETCH.search(value) for arg in args
    ),
    "sensitive_path_arg": lambda args: any(arg.get("sensitive_path") for arg in args),
    "env_object_arg": lambda args: any(arg.get("qualified") in ("process.env", "os.environ") for arg in args),
    "write_mode_sensitive_path": lambda args: bool(args) and args[0].get("sensitive_path") and any(
        (arg.get("mode") or "")[:1] in ("w", "a", "x") for arg in args
    ),
    "embedded_data_arg": lambda args: bool(args) and (
        args[0]["kind"] in ("string", "bytes", "template_plain") or args[0].get("contains_decode")
    ),
    "non_system_library": lambda args: bool(args) and not is_system_library(arg_string(args[0])),
}


def arg_string(arg) -> str | None:

    if arg["kind"] in ("string", "template_plain", "template", "bytes"):
        return arg.get("value")

    return None


SYSTEM_LIBRARIES = re.compile(
    r"(?i)^(?:c|m|libc(?:\.so(?:\.\d+)*)?|libm(?:\.so(?:\.\d+)*)?|libdl(?:\.so(?:\.\d+)*)?|"
    r"libpthread(?:\.so(?:\.\d+)*)?|msvcrt|kernel32|user32|advapi32|ntdll|shell32|ole32|ws2_32|"
    r"libSystem(?:\.B)?\.dylib|/usr/lib/libSystem\.B\.dylib|crypt32|bcrypt|secur32|gdi32|winmm|"
    r"libcrypto(?:\.so(?:\.\d+)*)?|libssl(?:\.so(?:\.\d+)*)?)(?:\.dll)?$"
)


def is_system_library(name: str | None) -> bool:

    if name is None:
        return False

    return bool(SYSTEM_LIBRARIES.match(name.strip()))


# ============================================================
# RULE TABLE
# ============================================================

JS_CHILD_PROCESS_CALLS = tuple(
    f"child_process.{name}"
    for name in ("exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork")
)

JS_NETWORK_MODULES = ("http", "https", "net", "tls", "dgram", "dns", "http2")

JS_NETWORK_LIBRARIES = ("axios", "node-fetch", "got", "request", "undici", "cross-fetch", "isomorphic-fetch")

JS_FS_DESTRUCTIVE = tuple(
    f"fs.{name}"
    for name in (
        "rm", "rmSync", "rmdir", "rmdirSync", "unlink", "unlinkSync", "truncate", "truncateSync",
        "ftruncate", "ftruncateSync", "chmod", "chmodSync", "remove", "removeSync", "emptyDir", "emptyDirSync",
        "promises.rm", "promises.rmdir", "promises.unlink", "promises.truncate", "promises.chmod",
    )
)

JS_FS_WRITES = tuple(
    f"fs.{name}"
    for name in (
        "writeFile", "writeFileSync", "appendFile", "appendFileSync", "createWriteStream",
        "promises.writeFile", "promises.appendFile", "outputFile", "outputFileSync",
        "copyFile", "copyFileSync", "renameSync", "rename",
    )
)

PY_SUBPROCESS_CALLS = tuple(
    f"subprocess.{name}"
    for name in ("run", "call", "Popen", "check_output", "check_call", "getoutput", "getstatusoutput")
) + (
    "os.system", "os.popen", "os.execl", "os.execle", "os.execlp", "os.execlpe", "os.execv", "os.execve",
    "os.execvp", "os.execvpe", "os.spawnl", "os.spawnle", "os.spawnlp", "os.spawnlpe", "os.spawnv",
    "os.spawnve", "os.spawnvp", "os.spawnvpe", "os.posix_spawn", "os.posix_spawnp", "os.startfile",
    "pty.spawn", "commands.getoutput", "commands.getstatusoutput", "asyncio.create_subprocess_exec",
    "asyncio.create_subprocess_shell",
)

PY_NETWORK_MODULES = (
    "socket", "urllib.request", "urllib2", "http.client", "httplib", "requests", "httpx", "aiohttp",
    "urllib3", "ftplib", "smtplib", "paramiko", "pycurl", "websocket", "websockets", "telnetlib",
)

PY_FS_DESTRUCTIVE = (
    "shutil.rmtree", "os.remove", "os.unlink", "os.rmdir", "os.removedirs", "os.chmod",
    "pathlib.Path().unlink", "pathlib.Path().rmdir", "pathlib.Path().chmod", "os.truncate",
)

PY_FS_WRITES = (
    "open", "io.open", "os.open", "codecs.open", "pathlib.Path().write_text", "pathlib.Path().write_bytes",
    "pathlib.Path().open", "shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move",
)

PY_DECODERS = (
    "base64.b64decode", "base64.b32decode", "base64.b16decode", "base64.b85decode", "base64.a85decode",
    "base64.urlsafe_b64decode", "base64.decodebytes", "base64.decodestring", "zlib.decompress",
    "lzma.decompress", "bz2.decompress", "gzip.decompress", "codecs.decode", "binascii.unhexlify",
    "binascii.a2b_base64", "binascii.a2b_hex", "bytes.fromhex",
)

PY_EXEC_SINKS = (
    "exec", "eval", "compile", "marshal.loads", "types.FunctionType", "types.CodeType",
    "builtins.exec", "builtins.eval",
) + PY_SUBPROCESS_CALLS

JS_EXEC_SINKS = (
    "eval", "Function", "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext", "vm.Script",
    "vm.compileFunction", "module._compile", "require",
) + JS_CHILD_PROCESS_CALLS


RULES = [

    # --------------------------------------------------------
    # process_execution
    # --------------------------------------------------------
    Rule("js.proc.import", "process_execution",
         "Imports the child_process module (can run operating-system commands).",
         {"type": "import", "names": ("child_process",)}, "low", 0.35, ("npm",)),
    Rule("js.proc.exec", "process_execution",
         "Runs an operating-system command through child_process.",
         {"type": "call", "names": JS_CHILD_PROCESS_CALLS}, "medium", 0.5, ("npm",)),
    Rule("js.proc.shell_download", "process_execution",
         "Passes a literal shell command that downloads or opens a remote shell (curl, wget, PowerShell, bash -c, /dev/tcp, nc).",
         {"type": "call", "names": JS_CHILD_PROCESS_CALLS, "predicate": "shell_fetch_literal"}, "high", 0.8, ("npm",)),
    Rule("js.proc.native_binding", "process_execution",
         "Uses process.binding / process.dlopen to reach native internals directly.",
         {"type": "call", "names": ("process.binding", "process.dlopen", "process._linkedBinding")}, "high", 0.7, ("npm",)),

    Rule("py.proc.exec", "process_execution",
         "Runs an operating-system command (subprocess, os.system, os.popen, os.exec*/spawn*, pty.spawn).",
         {"type": "call", "names": PY_SUBPROCESS_CALLS}, "medium", 0.5, ("pypi",)),
    Rule("py.proc.shell_download", "process_execution",
         "Passes a literal shell command that downloads or opens a remote shell (curl, wget, PowerShell, bash -c).",
         {"type": "call", "names": PY_SUBPROCESS_CALLS, "predicate": "shell_fetch_literal"}, "high", 0.8, ("pypi",)),
    Rule("py.proc.import", "process_execution",
         "Imports a process-execution module (subprocess, pty, commands).",
         {"type": "import", "names": ("subprocess", "pty", "commands")}, "info", 0.15, ("pypi",)),

    # --------------------------------------------------------
    # network_access
    # --------------------------------------------------------
    Rule("js.net.module", "network_access",
         "Imports a Node.js networking module (http, https, net, tls, dgram, dns, http2).",
         {"type": "import", "names": JS_NETWORK_MODULES}, "low", 0.35, ("npm",)),
    Rule("js.net.library", "network_access",
         "Imports an HTTP client library (axios, node-fetch, got, request, undici).",
         {"type": "import", "names": JS_NETWORK_LIBRARIES}, "low", 0.3, ("npm",)),
    Rule("js.net.request", "network_access",
         "Opens an outbound connection or request (http.request/get, net.connect, tls.connect, dgram socket, dns lookup).",
         {"type": "call", "names": tuple(
             f"{module}.{call}" for module in JS_NETWORK_MODULES
             for call in ("request", "get", "connect", "createConnection", "createSocket", "lookup", "resolve")
         )}, "medium", 0.5, ("npm",)),
    Rule("js.net.global", "network_access",
         "Uses a global network API (fetch, XMLHttpRequest, WebSocket).",
         {"type": "global_call", "names": ("fetch", "XMLHttpRequest", "WebSocket")}, "low", 0.35, ("npm",)),
    Rule("net.url_literal", "network_access",
         "Contains a hardcoded URL (only the host is recorded).",
         {"type": "string", "pattern": "url"}, "info", 0.15),
    Rule("net.ip_literal", "network_access",
         "Contains a hardcoded external IPv4 address.",
         {"type": "string", "pattern": "ip"}, "medium", 0.5),

    Rule("py.net.module", "network_access",
         "Imports a network module (socket, urllib.request, http.client, requests, httpx, aiohttp, urllib3, ftplib, smtplib, paramiko).",
         {"type": "import", "names": PY_NETWORK_MODULES}, "low", 0.3, ("pypi",)),
    Rule("py.net.request", "network_access",
         "Makes an outbound request or connection.",
         {"type": "call", "names": tuple(
             f"{module}.{call}"
             for module in ("requests", "httpx", "urllib3")
             for call in ("get", "post", "put", "patch", "delete", "request", "head", "Client", "PoolManager", "Session")
         ) + (
             "urllib.request.urlopen", "urllib.request.Request", "urllib.request.urlretrieve", "urllib2.urlopen",
             "http.client.HTTPConnection", "http.client.HTTPSConnection", "httplib.HTTPConnection",
             "socket.socket", "socket.create_connection", "socket.getaddrinfo", "socket.gethostbyname",
             "aiohttp.ClientSession", "ftplib.FTP", "smtplib.SMTP", "smtplib.SMTP_SSL", "paramiko.SSHClient",
             "telnetlib.Telnet",
         )}, "medium", 0.5, ("pypi",)),

    # --------------------------------------------------------
    # filesystem_destructive
    # --------------------------------------------------------
    Rule("js.fs.destructive", "filesystem_destructive",
         "Deletes, truncates or changes permissions of files (fs rm/unlink/rmdir/truncate/chmod, fs-extra remove).",
         {"type": "call", "names": JS_FS_DESTRUCTIVE}, "low", 0.3, ("npm",)),
    Rule("js.fs.rimraf", "filesystem_destructive",
         "Uses rimraf / del to delete directory trees.",
         {"type": "import", "names": ("rimraf", "del", "trash")}, "low", 0.3, ("npm",)),
    Rule("js.fs.sensitive_destructive", "filesystem_destructive",
         "Deletes or truncates a path in the user's home directory, a system directory or a parent directory.",
         {"type": "call", "names": JS_FS_DESTRUCTIVE, "predicate": "sensitive_path_arg"}, "high", 0.75, ("npm",)),
    Rule("js.fs.sensitive_write", "filesystem_destructive",
         "Writes to a path in the user's home directory (os.homedir(), HOME/USERPROFILE/APPDATA), /etc, C:\\ or a parent directory.",
         {"type": "call", "names": JS_FS_WRITES, "predicate": "sensitive_path_arg"}, "high", 0.65, ("npm",)),

    Rule("py.fs.destructive", "filesystem_destructive",
         "Deletes files or trees or changes permissions (shutil.rmtree, os.remove/unlink/rmdir/removedirs, pathlib unlink/rmdir, os.chmod).",
         {"type": "call", "names": PY_FS_DESTRUCTIVE}, "low", 0.3, ("pypi",)),
    Rule("py.fs.sensitive_destructive", "filesystem_destructive",
         "Deletes a path in the user's home directory, a system directory or a parent directory.",
         {"type": "call", "names": PY_FS_DESTRUCTIVE, "predicate": "sensitive_path_arg"}, "high", 0.75, ("pypi",)),
    Rule("py.fs.sensitive_write", "filesystem_destructive",
         "Writes to a path built from the home directory (expanduser, Path.home(), HOME/USERPROFILE/APPDATA), /etc or C:\\.",
         {"type": "call", "names": PY_FS_WRITES, "predicate": "write_mode_sensitive_path"}, "high", 0.65, ("pypi",)),

    # --------------------------------------------------------
    # env_access
    # --------------------------------------------------------
    Rule("env.read_benign", "env_access",
         "Reads a configuration environment variable (NODE_ENV, DEBUG, ...).",
         {"type": "env", "class": "benign"}, "info", 0.03),
    Rule("env.read", "env_access",
         "Reads an environment variable.",
         {"type": "env", "class": "other"}, "info", 0.12),
    Rule("env.read_sensitive", "env_access",
         "Reads a credential-like environment variable (registry/CI/cloud tokens, *_SECRET, *_KEY, *_PASSWORD).",
         {"type": "env", "class": "sensitive"}, "high", 0.65),
    Rule("env.bulk_enumeration", "env_access",
         "Reads the whole environment at once (Object.keys/entries/values, JSON.stringify or spread of process.env; dict(os.environ), os.environ.copy(), iteration, json.dumps).",
         {"type": "env", "bulk": True}, "high", 0.7),

    # --------------------------------------------------------
    # credential_access
    # --------------------------------------------------------
    Rule("cred.path_literal", "credential_access",
         "References a credential store path (.npmrc, .pypirc, .netrc, .ssh, id_rsa, .aws/credentials, .git-credentials, .docker/config.json, .kube/config, browser profiles, crypto wallets, /etc/passwd, /etc/shadow).",
         {"type": "string", "pattern": "credential"}, "medium", 0.55),
    Rule("py.cred.keyring", "credential_access",
         "Uses the keyring module (reads stored credentials).",
         {"type": "import", "names": ("keyring",)}, "medium", 0.45, ("pypi",)),

    # --------------------------------------------------------
    # dynamic_code_execution
    # --------------------------------------------------------
    Rule("js.dyn.eval", "dynamic_code_execution",
         "Evaluates a string as code (eval).",
         {"type": "global_call", "names": ("eval",)}, "medium", 0.5, ("npm",)),
    Rule("js.dyn.function", "dynamic_code_execution",
         "Builds a function from a string (new Function / Function(...)).",
         {"type": "global_call", "names": ("Function",)}, "medium", 0.45, ("npm",)),
    Rule("js.dyn.vm", "dynamic_code_execution",
         "Runs code through the vm module or module._compile.",
         {"type": "call", "names": (
             "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext", "vm.Script",
             "vm.compileFunction", "vm.SourceTextModule", "module._compile", "Module._compile",
             "module.constructor._compile",
         )}, "medium", 0.5, ("npm",)),
    Rule("js.dyn.require", "dynamic_code_execution",
         "Calls require() or import() with a computed (non-literal) module name.",
         {"type": "dynamic_import"}, "low", 0.3, ("npm",),
         limitations=("Static analysis cannot resolve dynamically constructed module names.",)),
    Rule("js.dyn.timer_string", "dynamic_code_execution",
         "Passes a string to setTimeout/setInterval (the string is evaluated as code).",
         {"type": "global_call", "names": ("setTimeout", "setInterval", "setImmediate"), "predicate": "first_arg_literal_string"},
         "medium", 0.5, ("npm",)),

    Rule("py.dyn.exec", "dynamic_code_execution",
         "Executes or evaluates code from a value (exec, eval, compile).",
         {"type": "call", "names": ("exec", "eval", "compile", "builtins.exec", "builtins.eval")}, "medium", 0.5, ("pypi",)),
    Rule("py.dyn.import", "dynamic_code_execution",
         "Imports a module whose name is computed at run time (__import__ / importlib.import_module with a non-literal argument).",
         {"type": "call", "names": ("__import__", "importlib.import_module", "importlib.__import__"),
          "predicate": "first_arg_not_literal"}, "low", 0.3, ("pypi",),
         limitations=("Static analysis cannot resolve dynamically constructed module names.",)),
    Rule("py.dyn.marshal", "dynamic_code_execution",
         "Loads serialized code objects (marshal.loads).",
         {"type": "call", "names": ("marshal.loads", "marshal.load")}, "high", 0.75, ("pypi",)),
    Rule("py.dyn.code_object", "dynamic_code_execution",
         "Constructs functions or code objects directly (types.FunctionType / types.CodeType).",
         {"type": "call", "names": ("types.FunctionType", "types.CodeType")}, "high", 0.7, ("pypi",)),
    Rule("py.dyn.pickle_embedded", "dynamic_code_execution",
         "Unpickles embedded or decoded data (unpickling can execute code).",
         {"type": "call", "names": ("pickle.loads", "pickle.load", "cPickle.loads", "dill.loads"),
          "predicate": "embedded_data_arg"}, "high", 0.7, ("pypi",)),
    Rule("py.dyn.ctypes", "dynamic_code_execution",
         "Loads a native library through ctypes that is not a well-known system library.",
         {"type": "call", "names": (
             "ctypes.CDLL", "ctypes.WinDLL", "ctypes.OleDLL", "ctypes.PyDLL", "ctypes.cdll.LoadLibrary",
             "ctypes.windll.LoadLibrary", "ctypes.LibraryLoader",
         ), "predicate": "non_system_library"}, "medium", 0.5, ("pypi",)),

    # --------------------------------------------------------
    # obfuscation (file metrics; obfuscation.py / py_obfuscation.py)
    # --------------------------------------------------------
    Rule("obf.high_entropy_literal", "obfuscation",
         "String literal of 200+ characters with Shannon entropy of at least 4.5 bits per character.",
         {"type": "metric"}, "medium", 0.45),
    Rule("obf.encoded_blob", "obfuscation",
         "Long base64 or hex encoded literal.",
         {"type": "metric"}, "low", 0.35),
    Rule("obf.hex_identifiers", "obfuscation",
         "Many _0x-style generated identifiers (typical of javascript-obfuscator output).",
         {"type": "metric"}, "high", 0.7, ("npm",)),
    Rule("obf.char_code_chain", "obfuscation",
         "Builds strings from character codes (String.fromCharCode chains / chr() joins).",
         {"type": "metric"}, "medium", 0.5),
    Rule("obf.escape_density", "obfuscation",
         "High density of \\x / \\u escape sequences.",
         {"type": "metric"}, "medium", 0.45),
    Rule("obf.string_array_rotation", "obfuscation",
         "String-table array rotation (push(shift()) loop), a javascript-obfuscator signature.",
         {"type": "metric"}, "high", 0.75, ("npm",)),
    Rule("obf.long_lines", "obfuscation",
         "Lines longer than 5,000 characters together with other obfuscation indicators.",
         {"type": "metric"}, "low", 0.3),
    Rule("obf.decode_then_execute", "obfuscation",
         "Decodes data (base64/hex/atob, or zlib/lzma/bz2/codecs in Python) and passes the result to a code or command execution sink.",
         {"type": "flow"}, "high", 0.85),
    Rule("obf.trojan_source", "obfuscation",
         "Contains Unicode bidirectional control characters that can make code display differently from how it runs (Trojan Source).",
         {"type": "metric"}, "high", 0.7),
    Rule("obf.string_assembly_import", "obfuscation",
         "Assembles a module or attribute name from string pieces passed to __import__/getattr.",
         {"type": "flow"}, "medium", 0.55, ("pypi",)),
    Rule("obf.commercial_obfuscator", "obfuscation",
         "Ships a commercial obfuscator runtime (e.g. PyArmor). Commercial obfuscation hinders review; it is not inherently malicious.",
         {"type": "file"}, "medium", 0.45, ("pypi",)),
    Rule("code.minified", "minified_code",
         "Minified code (long lines, short identifiers, low literal entropy, no decode-then-execute). Reported for context only.",
         {"type": "metric"}, "info", 0.02),

    # --------------------------------------------------------
    # install_script (npm lifecycle scripts; install_scripts.py)
    # --------------------------------------------------------
    Rule("install.lifecycle_script", "install_script",
         "Declares an install-time lifecycle script (preinstall, install, postinstall; prepare runs only for git/local installs).",
         {"type": "manifest"}, "low", 0.3, ("npm",)),
    Rule("install.network_fetch", "install_script",
         "Lifecycle script downloads content (curl, wget, Invoke-WebRequest, iwr).",
         {"type": "manifest"}, "high", 0.8, ("npm",)),
    Rule("install.inline_eval", "install_script",
         "Lifecycle script evaluates inline code (node -e / --eval / -p).",
         {"type": "manifest"}, "medium", 0.55, ("npm",)),
    Rule("install.pipe_to_shell", "install_script",
         "Lifecycle script pipes output into a shell (| sh, | bash, | powershell, iex).",
         {"type": "manifest"}, "high", 0.85, ("npm",)),
    Rule("install.base64_decode", "install_script",
         "Lifecycle script decodes base64 data.",
         {"type": "manifest"}, "high", 0.7, ("npm",)),
    Rule("install.env_token", "install_script",
         "Lifecycle script references a credential-like environment variable.",
         {"type": "manifest"}, "high", 0.7, ("npm",)),
    Rule("install.runs_new_file", "install_script",
         "Lifecycle script runs a file that is new in this version.",
         {"type": "manifest"}, "medium", 0.55, ("npm",)),
    Rule("install.runs_obfuscated_file", "install_script",
         "Lifecycle script runs a file with obfuscation indicators.",
         {"type": "manifest"}, "high", 0.8, ("npm",)),
    Rule("install.node_gyp", "install_script",
         "binding.gyp present: npm runs node-gyp rebuild at install even without an install script.",
         {"type": "file"}, "info", 0.1, ("npm",)),

    # --------------------------------------------------------
    # Python install-time vectors (python/py_install_vectors.py)
    # --------------------------------------------------------
    Rule("py.setup.top_level_code", "install_script",
         "setup.py runs code at module level besides imports, constants and setup() (it runs at build/install time).",
         {"type": "file"}, "low", 0.2, ("pypi",)),
    Rule("py.setup.cmdclass_override", "install_script",
         "setup.py overrides an install-time command (install, develop, egg_info, build_py, build_ext, sdist).",
         {"type": "file"}, "medium", 0.5, ("pypi",)),
    Rule("py.build.in_tree_backend", "install_script",
         "pyproject.toml uses a custom in-tree build backend (backend-path); its code runs at build time.",
         {"type": "file"}, "medium", 0.5, ("pypi",)),
    Rule("py.build.unlisted_backend", "install_script",
         "pyproject.toml names a build backend outside the reviewed list.",
         {"type": "file"}, "info", 0.1, ("pypi",)),
    Rule("py.pth.exec_line", "import_time_execution",
         ".pth file with an executable 'import' line: it runs at every interpreter start.",
         {"type": "file"}, "high", 0.75, ("pypi",)),
    Rule("py.sitecustomize", "import_time_execution",
         "Ships sitecustomize.py / usercustomize.py, which Python runs at interpreter start.",
         {"type": "file"}, "high", 0.75, ("pypi",)),
    Rule("py.import_time_side_effect", "import_time_execution",
         "Package __init__.py performs network, process or bulk environment access at module level (runs on import).",
         {"type": "file"}, "high", 0.7, ("pypi",)),

    # --------------------------------------------------------
    # native_binary / compiled_bytecode / archive_anomaly
    # --------------------------------------------------------
    Rule("native.binary_file", "native_binary",
         "Ships a native binary (ELF/PE/Mach-O/wasm content, .node addon, .so/.pyd/.dll/.dylib/.exe).",
         {"type": "file"}, "low", 0.3),
    Rule("py.bytecode", "compiled_bytecode",
         "Ships .pyc bytecode in an sdist or pure wheel (the bytecode may not match the source).",
         {"type": "file"}, "medium", 0.45, ("pypi",)),
    Rule("archive.anomaly", "archive_anomaly",
         "The archive contained a suspicious member (unsafe path, link, device, duplicate, unexpected layout).",
         {"type": "archive"}, "low", 0.3),

    # --------------------------------------------------------
    # manifest / release diff (package_diff.py)
    # --------------------------------------------------------
    Rule("manifest.lifecycle_script_added", "install_script",
         "A lifecycle script was added or changed compared with the baseline.",
         {"type": "manifest_diff"}, "high", 0.65, ("npm",)),
    Rule("manifest.new_dependency", "dependency_change",
         "A dependency was added compared with the baseline.",
         {"type": "manifest_diff"}, "info", 0.1),
    Rule("manifest.entry_point_new_file", "entry_point_change",
         "An entry point (main, bin, exports, console_scripts) now points to a file that is new in this version.",
         {"type": "manifest_diff"}, "medium", 0.45),
    Rule("release.artifact_divergence", "release_artifact",
         "The wheel and sdist of this release contain different modules; code in one cannot be reviewed from the other.",
         {"type": "release"}, "medium", 0.45, ("pypi",)),
    Rule("release.sdist_only", "release_artifact",
         "Only an sdist was published although earlier versions shipped wheels: installing it runs build code.",
         {"type": "release"}, "medium", 0.45, ("pypi",)),

    # --------------------------------------------------------
    # combination patterns (context_filter.py)
    # --------------------------------------------------------
    Rule("combo.network_with_secrets", "combination",
         "Network access together with environment or credential access in the same file (possible exfiltration).",
         {"type": "combination"}, "high", 0.85, modifiers=("pre_existing",)),
    Rule("combo.decode_execute", "combination",
         "Decoded data flows into code or command execution.",
         {"type": "combination"}, "high", 0.85, modifiers=("pre_existing",)),
    Rule("combo.install_runs_obfuscated_new_file", "combination",
         "An install script runs a newly added file with obfuscation or dynamic code execution.",
         {"type": "combination"}, "critical", 0.95, ("npm",), modifiers=("pre_existing",)),
    Rule("combo.install_time_network", "combination",
         "Install-time code (setup.py command override or lifecycle target) performs network or process access.",
         {"type": "combination"}, "high", 0.8, modifiers=("pre_existing",)),
    Rule("combo.import_time_exfiltration", "combination",
         "Import-time code performs network access together with environment access.",
         {"type": "combination"}, "high", 0.85, ("pypi",), modifiers=("pre_existing",)),
    Rule("combo.sdist_only_setup_change", "combination",
         "sdist-only release together with a changed setup.py.",
         {"type": "combination"}, "high", 0.7, ("pypi",), modifiers=("pre_existing",)),
]

RULES_BY_ID = {rule.id: rule for rule in RULES}

if len(RULES_BY_ID) != len(RULES):
    raise RuntimeError("Duplicate behavioral rule id.")


def rule(rule_id: str) -> Rule:
    return RULES_BY_ID[rule_id]


def rule_counts_by_category() -> dict:

    counts = {}

    for item in RULES:
        counts[item.category] = counts.get(item.category, 0) + 1

    return dict(sorted(counts.items()))


# ============================================================
# EVENT MATCHING
# ============================================================

def _index():

    by_type = {}

    for item in RULES:
        match_type = item.match["type"]

        if match_type not in ("import", "call", "global_call", "env", "string", "dynamic_import"):
            continue

        for ecosystem in item.ecosystems:
            by_type.setdefault((ecosystem, match_type), []).append(item)

    return by_type


EVENT_RULES = _index()


def match_event(event: dict, ecosystem: str) -> list:
    """
    [(Rule, api, data)] for one extractor event. A call matched by a
    predicated rule (e.g. js.proc.shell_download) is also reported
    under its plain rule (js.proc.exec), so the capability itself is
    always counted.
    """

    matches = []
    event_type = event["type"]

    if event_type in ("call", "new"):

        name = event["name"]
        args = event.get("args", [])

        for candidate_type in ("call", "global_call"):
            for item in EVENT_RULES.get((ecosystem, candidate_type), ()):

                # Aliases are resolved first, so a module binding
                # (node-fetch) never resolves to a global name (fetch),
                # while const e = eval; e(...) still resolves to eval.
                if name not in item.match["names"]:
                    continue

                predicate = item.match.get("predicate")

                if predicate and not PREDICATES[predicate](args):
                    continue

                matches.append((item, name, {}))

    elif event_type == "import":

        for item in EVENT_RULES.get((ecosystem, "import"), ()):

            name = event["name"]

            if name in item.match["names"] or any(name.startswith(module + ".") for module in item.match["names"]):
                matches.append((item, name, {}))

    elif event_type == "dynamic_import":

        for item in EVENT_RULES.get((ecosystem, "dynamic_import"), ()):
            matches.append((item, event["name"], {}))

    elif event_type == "env":

        env_class = "bulk" if event.get("bulk") else classify_env_name(event.get("name"))

        for item in EVENT_RULES.get((ecosystem, "env"), ()):

            if event.get("bulk"):
                if item.match.get("bulk"):
                    matches.append((item, event.get("api") or "environment", {"bulk": True}))
                continue

            if item.match.get("class") == env_class:
                data = {"variable": event.get("name")} if event.get("name") else {"variable": None}
                matches.append((item, event.get("api") or "environment", data))

    elif event_type == "string":

        value = event["value"]

        for item in EVENT_RULES.get((ecosystem, "string"), ()):

            pattern = item.match["pattern"]

            if pattern == "url" or pattern == "ip":
                host = literal_host(value)

                if host is None:
                    continue

                is_ip = bool(IPV4_LITERAL.fullmatch(host))

                if (pattern == "ip") != is_ip:
                    continue

                matches.append((item, host, {"host": host}))

            elif pattern == "credential":
                found = CREDENTIAL_PATH.search(value) if len(value) <= 400 else None

                if found:
                    reference = found.group(0).strip("'\"\\/ ~")[:60]
                    matches.append((item, reference, {"reference": reference}))

    return matches


def sensitive_path_literal(value: str) -> bool:
    """
    True for literal paths in system/home locations or that climb out
    of the package (/etc, C:\\, ~, ..).
    """

    stripped = value.strip()

    return (
        stripped.startswith("/etc")
        or stripped.startswith("~")
        or bool(re.match(r"(?i)^[a-z]:\\", stripped))
        or stripped.startswith("../")
        or stripped.startswith("..\\")
        or stripped == ".."
        or "/../" in stripped
    )


SENSITIVE_PATH_ENV = ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOMEPATH", "HOMEDRIVE", "XDG_CONFIG_HOME")
