"""
An in-process fake registry for tests and offline demos: a requests
transport adapter that answers from a route table instead of the
network. Mount it on a requests.Session and pass that session to
AcquisitionService / RegistryHttpClient.

Fixture files (ml_engines/package_acquisition/fixtures/*.json, written
by evaluation/tools/seed_cache.py export-fixture) can be served with
serve_fixture().
"""

import io
import json
from pathlib import Path

import requests
from requests.adapters import BaseAdapter
from requests.structures import CaseInsensitiveDict
from requests.utils import requote_uri

from ml_engines.package_acquisition.names import pypi_path, registry_path


FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def canonical_url(url: str) -> str:
    return requote_uri(url)


class FakeRegistry(BaseAdapter):
    """
    Routes: url -> (status, body bytes, headers) or a callable
    (request) -> that tuple. A callable may raise a requests exception
    to simulate a network failure. Unknown URLs get 404.
    """

    def __init__(self):

        super().__init__()
        self.routes = {}
        self.calls = []

    def add(self, url: str, body: bytes = b"", status: int = 200, headers: dict | None = None):
        self.routes[canonical_url(url)] = (status, body, dict(headers or {}))

    def add_json(self, url: str, data, status: int = 200, headers: dict | None = None):
        self.add(url, json.dumps(data).encode("utf-8"), status, {"Content-Type": "application/json", **(headers or {})})

    def add_handler(self, url: str, handler):
        self.routes[canonical_url(url)] = handler

    def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):

        url = canonical_url(request.url)
        self.calls.append(url)
        route = self.routes.get(url)

        if route is None:
            status, body, headers = 404, b'{"error":"Not found"}', {}
        elif callable(route):
            status, body, headers = route(request)
        else:
            status, body, headers = route

        response = requests.Response()
        response.status_code = status
        response.headers = CaseInsensitiveDict(headers)
        response.raw = io.BytesIO(body)
        response.url = request.url
        response.request = request
        response.encoding = "utf-8"

        return response

    def close(self):
        pass


def session_for(registry: FakeRegistry) -> requests.Session:

    session = requests.Session()
    session.mount("https://", registry)
    session.mount("http://", registry)

    return session


def load_fixture(name: str) -> dict:

    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


def serve_fixture(registry: FakeRegistry, fixture: dict, registry_url: str = "https://registry.npmjs.org"):
    """
    Register a fixture's documents at their real URLs.
    """

    name = fixture["name"]
    documents = fixture["documents"]

    if fixture["ecosystem"] == "npm":
        registry.add_json(f"{registry_url.rstrip('/')}/{registry_path(name)}", documents["packument"])
        return

    path = pypi_path(name)
    registry.add_json(f"https://pypi.org/pypi/{path}/json", documents["project"])

    if "simple" in documents:
        registry.add_json(f"https://pypi.org/simple/{path}/", documents["simple"])

    provenance_urls = {
        entry.get("filename"): entry.get("provenance")
        for entry in documents.get("simple", {}).get("files", [])
    }

    for kind, document in documents.items():

        if kind.startswith("version:"):
            registry.add_json(f"https://pypi.org/pypi/{path}/{kind.split(':', 1)[1]}/json", document)

        if kind.startswith("provenance:"):
            url = provenance_urls.get(kind.split(":", 1)[1])
            if url:
                registry.add_json(url, document)
