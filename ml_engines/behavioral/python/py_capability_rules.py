"""
Python-specific name sets used by the Python extractor and install
vector analysis. The rules themselves (ids, categories, severities)
are in the shared table, ml_engines/behavioral/capability_rules.py,
under the "py." prefix and the shared env./cred./net./obf. rules;
python_rules() lists the ones that apply to PyPI packages.
"""

from ml_engines.behavioral.capability_rules import PY_DECODERS, PY_EXEC_SINKS, RULES


# Calls whose result is the whole environment (or that serialize it).
ENV_BULK_CALLS = {
    "dict", "json.dumps", "str", "repr", "list", "tuple", "sorted", "set", "pprint.pformat",
    "os.environ.copy", "os.environ.items", "os.environ.keys", "os.environ.values",
}

ENV_GETTERS = {"os.getenv", "os.environ.get", "os.getenvb", "os.environb.get"}

HOME_CALLS = {"os.path.expanduser", "pathlib.Path.home", "pathlib.Path().home", "os.path.expandvars"}

HOME_ENV = {"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOMEPATH", "HOMEDRIVE", "XDG_CONFIG_HOME"}

PATH_CONSTRUCTORS = {
    "pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath", "pathlib.WindowsPath", "pathlib.Path.home",
    "pathlib.Path.cwd", "pathlib.Path().home", "pathlib.Path().expanduser", "pathlib.Path().resolve",
}

IMPORTERS = {"__import__", "importlib.import_module", "importlib.__import__"}

# Python 2 style "data".decode("base64").
LEGACY_CODECS = {"base64", "base_64", "hex", "zlib", "zip", "rot13", "rot_13", "bz2", "uu"}

# Build backends reviewed as standard (PEP 517). Anything else is
# reported as info (py.build.unlisted_backend).
REVIEWED_BACKENDS = {
    "setuptools.build_meta", "setuptools.build_meta:__legacy__", "hatchling.build", "flit_core.buildapi",
    "poetry.core.masonry.api", "pdm.backend", "maturin", "scikit_build_core.build", "mesonpy",
    "pdm.pep517.api", "poetry.masonry.api", "flit.buildapi", "sipbuild.api", "enscons.api",
    "whey", "jupyter_packaging.build_api", "hatchling.ouroboros", "uv_build",
}

INSTALL_COMMANDS = {"install", "develop", "egg_info", "build_py", "build_ext", "sdist", "bdist_wheel",
                    "build", "install_lib", "install_scripts", "easy_install", "bdist_egg", "editable_wheel"}


def python_rules() -> list:
    return [rule for rule in RULES if "pypi" in rule.ecosystems]


__all__ = [
    "ENV_BULK_CALLS", "ENV_GETTERS", "HOME_CALLS", "HOME_ENV", "PATH_CONSTRUCTORS", "IMPORTERS",
    "LEGACY_CODECS", "REVIEWED_BACKENDS", "INSTALL_COMMANDS", "PY_DECODERS", "PY_EXEC_SINKS", "python_rules",
]
