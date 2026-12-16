"""
Python install-time vectors (Phase 10 coverage): helper branches of
ml_engines/behavioral/python/py_install_vectors.py, on synthetic text only.
Nothing here imports or runs the analyzed code (ast / tomllib / configparser).
"""

import ast
from types import SimpleNamespace

from ml_engines.behavioral.python import py_install_vectors as vectors


def expr(source):
    return ast.parse(source, mode="eval").body


def test_constant_like_covers_literals_containers_and_calls():

    assert vectors.constant_like(expr("'x'"))
    assert vectors.constant_like(expr("['a', ('b', 1), {'c'}]"))
    assert vectors.constant_like(expr("{'k': 'v', **other}"))
    assert vectors.constant_like(expr("name"))
    assert vectors.constant_like(expr("f'{x}-1'"))
    assert not vectors.constant_like(expr("compute()"))
    assert not vectors.constant_like(expr("['ok', compute()]"))
    assert not vectors.constant_like(expr("{'k': compute()}"))


def test_import_aliases_and_dotted_names():

    tree = ast.parse("import setuptools.command.install as inst\nfrom distutils.core import setup as s\nimport os.path\n")
    aliases = vectors.import_aliases(tree)

    assert aliases["inst"] == "setuptools.command.install"
    assert aliases["s"] == "distutils.core.setup"
    assert aliases["os"] == "os"
    assert vectors.dotted(expr("inst.install"), aliases) == "setuptools.command.install.install"
    assert vectors.dotted(expr("call().attr"), aliases) is None
    assert vectors.is_setup_call(expr("s(name='x')"), aliases)
    assert not vectors.is_setup_call(expr("print('x')"), aliases)


def test_command_base():

    assert vectors.command_base("setuptools.command.install.install") == "install"
    assert vectors.command_base("setuptools.command.build_py.build_py") == "build_py"
    assert vectors.command_base("mypkg.helpers.install") is None
    assert vectors.command_base(None) is None
    assert vectors.command_base("install") is None


def test_setup_py_that_does_not_parse_yields_nothing():

    assert vectors.setup_py_hits("setup.py", "def broken(:\n") == []


def test_pyproject_backends():

    assert vectors.pyproject_hits("pyproject.toml", "not = [valid toml") == []
    assert vectors.pyproject_hits("pyproject.toml", "[project]\nname = 'x'\n") == []

    in_tree = vectors.pyproject_hits(
        "pyproject.toml",
        '[build-system]\nrequires = []\nbuild-backend = "backend"\nbackend-path = ["_build"]\n',
    )

    assert {hit.rule_id for hit in in_tree} == {"py.build.in_tree_backend", "py.build.unlisted_backend"}
    assert in_tree[0].line == 3

    reviewed = vectors.pyproject_hits(
        "pyproject.toml", '[build-system]\nrequires = ["setuptools"]\nbuild-backend = "setuptools.build_meta"\n'
    )

    assert reviewed == []


def test_pth_files_need_an_import_line():

    assert vectors.pth_hits("paths.pth", "src\n../lib\n") == []

    hits = vectors.pth_hits("evil.pth", "src\nimport os; os.system('x')\nimport\tsys\n")

    assert hits[0].rule_id == "py.pth.exec_line" and hits[0].line == 2
    assert hits[0].data["executable_lines"] == 2


def snapshot(files):
    return SimpleNamespace(files={path: None for path in files}, text=dict(files))


def test_module_and_entry_point_files():

    snap = snapshot({
        "demo/__init__.py": "",
        "src/tool.py": "",
        "demo-1.0.dist-info/entry_points.txt": "[console_scripts]\ndemo = demo:main\ntool = tool:run [extra]\n[other]\nx = y\n",
        "broken.dist-info/entry_points.txt": "not an ini file [[[",
    })

    assert vectors.module_files(snap, "demo") == ["demo/__init__.py"]
    assert vectors.module_files(snap, "tool") == ["src/tool.py"]
    assert vectors.module_files(snap, "missing") == []
    assert vectors.entry_point_files(snap) == ["demo/__init__.py", "src/tool.py"]


def test_analyze_records_sitecustomize_and_pth_targets():

    snap = snapshot({
        "sitecustomize.py": "import os\n",
        "usercustomize.py": None,
        "evil.pth": "import os\n",
        "plain.pth": "src\n",
        "pyproject.toml": '[build-system]\nbuild-backend = "custom.backend"\n',
    })
    snap.text = {key: value for key, value in snap.text.items() if value is not None}
    results, targets, entry_points = vectors.analyze(snap, [])
    rules = sorted(hit.rule_id for hit in results)

    assert rules.count("py.sitecustomize") == 2
    assert "py.pth.exec_line" in rules and "py.build.unlisted_backend" in rules
    assert {"sitecustomize.py", "usercustomize.py", "evil.pth"} <= set(targets)
    assert "plain.pth" not in targets
    assert entry_points == []
