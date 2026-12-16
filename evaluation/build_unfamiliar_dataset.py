"""
SupplyGuard — Unfamiliar Registry Package Dataset Builder

Purpose:
    Collect up to 30 npm and 30 PyPI package candidates
    that are absent from the detector's reference cache.

Verification:
    - Query official package registry metadata.
    - Confirm the returned package identity.
    - Confirm a published version is reported.
    - Exclude packages in the local reference cache.

Outputs:
    evaluation/unfamiliar_registry_candidates.csv
    evaluation/unfamiliar_registry_audit_TIMESTAMP.csv

IMPORTANT:
    Registry existence does NOT establish package safety.
    Candidates require human review before being labelled
    as legitimate evaluation examples.
"""

import csv
import hashlib
import json
import re
import time

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


# ============================================================
# CONFIGURATION
# ============================================================

ROOT = Path(__file__).resolve().parents[1]

EVALUATION_DIR = ROOT / "evaluation"

REFERENCE_NAMES_FILE = (
    ROOT
    / "ml_engines"
    / "typosquat"
    / "reference_names.json"
)

OUTPUT_FILE = (
    EVALUATION_DIR
    / "unfamiliar_registry_candidates.csv"
)

TARGET_PER_ECOSYSTEM = 30

REQUEST_TIMEOUT = 10

REQUEST_DELAY = 0.25

MAX_RESPONSE_BYTES = 6 * 1024 * 1024


# ============================================================
# CANDIDATE NAME POOLS
#
# These are candidate names only.
# Their existence and cache absence are checked at runtime.
#
# Add more names here if the script reports a shortage.
# ============================================================

NPM_SEEDS = """
kleur
colorette
picocolors
lilconfig
cosmiconfig
postcss-load-config
rollup-plugin-visualizer
vite-plugin-inspect
vite-plugin-checker
vite-plugin-pwa
vite-tsconfig-paths
vite-plugin-svgr
vite-plugin-dts
vite-plugin-compression
vite-plugin-html
vite-plugin-mock
vite-plugin-pages
vite-plugin-eslint
vite-plugin-node
vite-plugin-solid
unplugin-auto-import
unplugin-vue-components
unplugin-icons
unplugin-fonts
unplugin-turbo-console
unplugin-vue-router
unplugin-dts
unplugin-imagemin
unplugin-swc
vite-plugin-vue-devtools
vite-plugin-vue-inspector
vite-plugin-vue-layouts
vite-plugin-svg-icons
vite-plugin-static-copy
vite-plugin-top-level-await
vite-plugin-wasm
vite-plugin-live-reload
vite-plugin-federation
vite-plugin-ssr
vite-plugin-singlefile
rollup-plugin-copy
rollup-plugin-delete
rollup-plugin-terser
rollup-plugin-postcss
rollup-plugin-typescript2
rollup-plugin-node-polyfills
rollup-plugin-polyfill-node
rollup-plugin-serve
rollup-plugin-livereload
rollup-plugin-analyzer
rollup-plugin-summary
rollup-plugin-sizes
rollup-plugin-license
rollup-plugin-visualizer
rollup-plugin-filesize
eslint-plugin-unicorn
eslint-plugin-sonarjs
eslint-plugin-security
eslint-plugin-promise
eslint-plugin-import
eslint-plugin-n
eslint-plugin-regexp
eslint-plugin-perfectionist
eslint-plugin-functional
eslint-plugin-jsonc
eslint-plugin-yml
eslint-plugin-markdown
eslint-plugin-jsdoc
eslint-plugin-deprecation
eslint-plugin-unused-imports
eslint-plugin-simple-import-sort
eslint-plugin-import-x
eslint-plugin-vitest
eslint-plugin-playwright
eslint-plugin-testing-library
eslint-plugin-jest-dom
eslint-plugin-react-hooks
eslint-plugin-react-refresh
eslint-plugin-vue
eslint-plugin-svelte
eslint-plugin-astro
""".split()


PYPI_SEEDS = """
rich-click
textual
cyclopts
asyncclick
click-default-group
click-option-group
click-help-colors
questionary
inquirerpy
prompt-toolkit
coloredlogs
humanfriendly
blessed
blessings
curtsies
urwid
urwid-readline
pyfiglet
alive-progress
halo
yaspin
progressbar2
enlighten
pathvalidate
puremagic
ftfy
text-unidecode
python-slugify
inflection
pluralizer
parsedatetime
maya
delorean
workalendar
business-duration
portion
sortedcollections
bidict
boltons
iteration-utilities
frozendict
immutables
pyrsistent
cattrs
adaptix
mashumaro
dacite
dataclass-wizard
dataclasses-json
msgspec
orjson
ujson
python-rapidjson
rapidfuzz
thefuzz
jellyfish
textdistance
recordlinkage
nameparser
phonenumbers
email-validator
validators
rfc3986
rfc3987
uritools
furl
yarl
multidict
frozenlist
aiosignal
async-timeout
aiolimiter
tenacity
backoff
stamina
cachetools
diskcache
requests-cache
httpx-cache
hishel
respx
pytest-httpx
pytest-randomly
pytest-repeat
pytest-timeout
pytest-sugar
pytest-cov
pytest-xdist
""".split()


SEEDS = {
    "npm": NPM_SEEDS,
    "pypi": PYPI_SEEDS,
}


# ============================================================
# ADDITIONAL PYPI CANDIDATES
# Step 5.11.9.1 — Expand the candidate pool
#
# These names are unverified suggestions.
# The existing builder must verify registry identity,
# published version, and reference-cache absence.
# ============================================================

ADDITIONAL_PYPI_SEEDS = """
django-ninja-extra
django-htmx
django-unfold
django-jazzmin
django-browser-reload
django-cors-headers
django-filter
django-tables2
django-import-export
django-simple-history
django-allauth
django-storages
django-environ
django-anymail
django-crispy-forms
crispy-bootstrap5
django-widget-tweaks
django-axes
django-ratelimit
django-redis
django-cacheops
django-model-utils
django-polymorphic
django-treebeard
django-mptt
django-guardian
django-constance
django-solo
django-waffle
django-health-check
django-cleanup
django-q2
django-rq
django-celery-beat
django-celery-results
fastapi-cli
fastapi-pagination
fastapi-users
fastapi-limiter
fastapi-cache2
fastapi-plugins
fastapi-utils
fastapi-mail
fastapi-sso
fastapi-filter
fastapi-versioning
fastapi-events
litestar
litestar-htmx
granian
uvicorn-worker
asgi-lifespan
starlette-admin
starlette-context
starlette-exporter
starlette-prometheus
flask-limiter
flask-caching
flask-talisman
flask-login
flask-wtf
flask-migrate
flask-smorest
flask-restx
flask-babel
flask-socketio
flask-cors
flask-compress
pytest-django
pytest-httpserver
pytest-lazy-fixtures
pytest-split
pytest-check
pytest-order
pytest-testmon
pytest-subtests
pytest-regressions
pytest-recording
pytest-socket
pytest-freezegun
pytest-env
pytest-insta
pytest-clarity
pytest-picked
pytest-benchmark
pytest-aiohttp
pytest-ruff
pytest-variables
pytest-multihost
pytest-flake8
pytest-mypy
django-simple-captcha
django-recaptcha
django-imagekit
tortoise-orm
peewee-async
rq-scheduler
""".split()

# Preserve all existing candidates.
SEEDS["pypi"].extend(ADDITIONAL_PYPI_SEEDS)


# ============================================================
# NAME NORMALIZATION
# ============================================================

def normalize_pypi(name):
    """
    PyPI package identities treat runs of
    hyphens, underscores and dots equivalently.
    """

    return re.sub(
        r"[-_.]+",
        "-",
        name.lower().strip(),
    )


# ============================================================
# LOAD REFERENCE CACHE
# ============================================================

def load_reference_names():

    if not REFERENCE_NAMES_FILE.exists():
        raise FileNotFoundError(
            f"Reference names not found: {REFERENCE_NAMES_FILE}"
        )

    with REFERENCE_NAMES_FILE.open("r", encoding="utf-8") as file:
        packages = json.load(file).get("packages")

    if not isinstance(packages, (list, tuple)):
        raise ValueError(
            "Reference cache has an invalid package list."
        )

    names = set()

    for package in packages:

        if not isinstance(package, dict):
            continue

        name = package.get("name")

        if isinstance(name, str) and name.strip():
            names.add(
                name.lower().strip()
            )

    if not names:
        raise ValueError(
            "No reference package names were loaded."
        )

    return names


# ============================================================
# OFFICIAL REGISTRY URLS
# ============================================================

def get_registry_url(ecosystem, name):

    encoded_name = quote(
        name,
        safe="",
    )

    if ecosystem == "npm":

        return (
            "https://registry.npmjs.org/"
            + encoded_name
        )

    if ecosystem == "pypi":

        return (
            "https://pypi.org/pypi/"
            + encoded_name
            + "/json"
        )

    raise ValueError(
        f"Unsupported ecosystem: {ecosystem}"
    )


# ============================================================
# REGISTRY REQUEST
# ============================================================

def fetch_metadata(ecosystem, name):

    url = get_registry_url(
        ecosystem,
        name,
    )

    if ecosystem == "npm":

        accept_header = (
            "application/vnd.npm.install-v1+json"
        )

    else:

        accept_header = "application/json"

    request = Request(

        url,

        headers={
            "User-Agent": (
                "SupplyGuard-FYP-Evaluation/1.0"
            ),
            "Accept": accept_header,
        },

    )

    try:

        with urlopen(
            request,
            timeout=REQUEST_TIMEOUT,
        ) as response:

            # Prevent downloading unexpectedly huge
            # registry responses.

            raw_data = response.read(
                MAX_RESPONSE_BYTES + 1
            )

            if len(raw_data) > MAX_RESPONSE_BYTES:

                return {
                    "status": "response_too_large",
                    "version": "",
                    "registry_url": url,
                }

            metadata = json.loads(
                raw_data.decode("utf-8")
            )

    except HTTPError as error:

        return {
            "status": f"http_{error.code}",
            "version": "",
            "registry_url": url,
        }

    except (
        URLError,
        TimeoutError,
        OSError,
        ValueError,
    ) as error:

        return {
            "status": (
                "request_error_"
                + type(error).__name__
            ),
            "version": "",
            "registry_url": url,
        }

    if not isinstance(metadata, dict):

        return {
            "status": "invalid_metadata",
            "version": "",
            "registry_url": url,
        }

    # --------------------------------------------------------
    # npm response validation
    # --------------------------------------------------------

    if ecosystem == "npm":

        returned_name = str(
            metadata.get("name") or ""
        ).lower().strip()

        tags = metadata.get(
            "dist-tags",
            {},
        )

        version = (
            tags.get("latest", "")
            if isinstance(tags, dict)
            else ""
        )

        identity_matches = (
            returned_name == name.lower()
        )

    # --------------------------------------------------------
    # PyPI response validation
    # --------------------------------------------------------

    else:

        info = metadata.get(
            "info",
            {},
        )

        if not isinstance(info, dict):

            return {
                "status": "invalid_metadata",
                "version": "",
                "registry_url": url,
            }

        returned_name = str(
            info.get("name") or ""
        )

        version = info.get(
            "version",
            "",
        )

        identity_matches = (
            normalize_pypi(returned_name)
            == normalize_pypi(name)
        )

    if not identity_matches:

        return {
            "status": "identity_mismatch",
            "version": "",
            "registry_url": url,
        }

    if not isinstance(version, str) or not version.strip():

        return {
            "status": "missing_latest_version",
            "version": "",
            "registry_url": url,
        }

    # Avoid spreadsheet formula interpretation
    # from an unexpected publisher-controlled version.

    if not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._+!-]*",
        version,
    ):

        return {
            "status": "unexpected_version_format",
            "version": "",
            "registry_url": url,
        }

    return {
        "status": "registry_verified",
        "version": version,
        "registry_url": url,
    }


# ============================================================
# CSV WRITER
# ============================================================

def write_csv(path, rows, fieldnames):

    with path.open(
        "x",
        encoding="utf-8",
        newline="",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
        )

        writer.writeheader()

        writer.writerows(rows)


# ============================================================
# MAIN DATASET BUILDER
# ============================================================

def build():

    print("=" * 65)

    print(
        "SUPPLYGUARD — UNFAMILIAR DATASET BUILDER"
    )

    print("=" * 65)

    EVALUATION_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    # Never overwrite an existing candidate dataset.

    if OUTPUT_FILE.exists():

        raise FileExistsError(
            "Candidate dataset already exists. "
            "It will not be overwritten:\n"
            f"{OUTPUT_FILE}"
        )

    reference_names = load_reference_names()

    print(
        f"\n[+] Loaded {len(reference_names)} "
        "unique reference names."
    )

    print(
        "[+] Checking official registry metadata..."
    )

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%d_%H%M%S_%f")

    audit_file = (
        EVALUATION_DIR
        / f"unfamiliar_registry_audit_{timestamp}.csv"
    )

    checked_at = datetime.now(
        timezone.utc
    ).isoformat()

    selected = []

    audit = []

    selected_names = set()

    counts = Counter()

    # --------------------------------------------------------
    # Collect npm and PyPI candidates separately.
    # --------------------------------------------------------

    for ecosystem in (
        "npm",
        "pypi",
    ):

        print(
            f"\n[+] Processing {ecosystem.upper()}..."
        )

        seen_seeds = set()

        for package_name in SEEDS[ecosystem]:

            if counts[ecosystem] >= TARGET_PER_ECOSYSTEM:
                break

            package_name = (
                package_name.lower().strip()
            )

            if not package_name:
                continue

            if package_name in seen_seeds:
                continue

            seen_seeds.add(
                package_name
            )

            # The actual detector uses a global
            # exact-name reference lookup.

            if package_name in reference_names:

                audit.append({
                    "ecosystem": ecosystem,
                    "package_name": package_name,
                    "status": "present_in_reference_cache",
                    "version": "",
                    "registry_url": "",
                })

                continue

            # Avoid ambiguous names appearing in
            # both ecosystem groups.

            if package_name in selected_names:

                audit.append({
                    "ecosystem": ecosystem,
                    "package_name": package_name,
                    "status": "duplicate_across_ecosystems",
                    "version": "",
                    "registry_url": "",
                })

                continue

            response = fetch_metadata(
                ecosystem,
                package_name,
            )

            audit.append({

                "ecosystem": ecosystem,

                "package_name": package_name,

                "status": response["status"],

                "version": response["version"],

                "registry_url": response["registry_url"],

            })

            if response["status"] != "registry_verified":

                print(
                    f"[-] {package_name}: "
                    f"{response['status']}"
                )

                time.sleep(
                    REQUEST_DELAY
                )

                continue

            selected_names.add(
                package_name
            )

            counts[ecosystem] += 1

            selected.append({

                "package_name": package_name,

                "ecosystem": ecosystem,

                "registry_version": response["version"],

                "registry_url": response["registry_url"],

                "cache_absent": "True",

                "verified_at_utc": checked_at,

                # Do not automatically label
                # a registered package as safe.

                "manual_review_status": "pending",

                "expected_label": "",

                "review_notes": "",

            })

            print(
                f"[{counts[ecosystem]}/{TARGET_PER_ECOSYSTEM}] "
                f"{package_name} "
                f"({ecosystem})"
            )

            time.sleep(
                REQUEST_DELAY
            )

    # --------------------------------------------------------
    # Save full audit, even if collection was incomplete.
    # --------------------------------------------------------

    audit_fields = [
        "ecosystem",
        "package_name",
        "status",
        "version",
        "registry_url",
    ]

    write_csv(
        audit_file,
        audit,
        audit_fields,
    )

    print(
        "\n[+] Registry audit saved:"
    )

    print(audit_file)

    # --------------------------------------------------------
    # Require exact requested counts.
    # --------------------------------------------------------

    npm_count = counts["npm"]

    pypi_count = counts["pypi"]

    if (
        npm_count != TARGET_PER_ECOSYSTEM
        or
        pypi_count != TARGET_PER_ECOSYSTEM
    ):

        print(
            "\n[INCOMPLETE] Candidate target not reached."
        )

        print(
            f"npm  : {npm_count}/{TARGET_PER_ECOSYSTEM}"
        )

        print(
            f"PyPI : {pypi_count}/{TARGET_PER_ECOSYSTEM}"
        )

        raise RuntimeError(
            "Not enough verified, cache-absent candidates. "
            "Review the audit file, add more curated names "
            "to NPM_SEEDS or PYPI_SEEDS, and rerun. "
            "No final candidate dataset was created."
        )

    # --------------------------------------------------------
    # Save the candidate dataset once.
    # --------------------------------------------------------

    dataset_fields = [

        "package_name",

        "ecosystem",

        "registry_version",

        "registry_url",

        "cache_absent",

        "verified_at_utc",

        "manual_review_status",

        "expected_label",

        "review_notes",

    ]

    write_csv(
        OUTPUT_FILE,
        selected,
        dataset_fields,
    )

    digest = hashlib.sha256(
        OUTPUT_FILE.read_bytes()
    ).hexdigest()

    print("\n" + "=" * 65)

    print("[PASS] CANDIDATE DATASET CREATED")

    print("=" * 65)

    print(
        f"Total candidates : {len(selected)}"
    )

    print(
        f"npm candidates   : {npm_count}"
    )

    print(
        f"PyPI candidates  : {pypi_count}"
    )

    print(
        "\nDataset:"
    )

    print(
        OUTPUT_FILE
    )

    print(
        "\nSHA-256:"
    )

    print(
        digest
    )

    print(
        "\n[IMPORTANT] All labels remain pending "
        "manual verification."
    )

    print(
        "[IMPORTANT] Do not run classification "
        "evaluation on this file yet."
    )


if __name__ == "__main__":

    build()