import ast
import json
from pathlib import Path

import numpy as np
import pytest

import detector as detector_module
from detector import (
    MODEL_NAME,
    MODEL_REVISION,
    ModelNotAvailableError,
    TyposquatDetector,
    load_pinned_model,
    load_reference_data,
    save_reference_data,
)


@pytest.fixture(scope="module")
def npm_detector():
    return TyposquatDetector(ecosystem="npm")


@pytest.fixture(scope="module")
def pypi_detector():
    return TyposquatDetector(ecosystem="pypi")


# ------------------------------------------------------------
# DETECTION
# ------------------------------------------------------------

def test_legitimate_numpy(pypi_detector):
    results = pypi_detector.detect("numpy")

    assert results == []


def test_legitimate_requests(pypi_detector):
    results = pypi_detector.detect("requests")

    assert results == []


def test_typosquat_numppy(pypi_detector):
    results = pypi_detector.detect("numppy")

    assert len(results) > 0
    assert results[0]["similar_to"].lower() == "numpy"
    assert results[0]["suspicious"] is True


def test_unrelated_package(npm_detector):
    results = npm_detector.detect("supplyguard-completely-unrelated-test")

    assert results == []


def test_delimiter_typosquat_crossenv(npm_detector):
    results = npm_detector.detect("crossenv")

    assert len(results) > 0
    assert results[0]["similar_to"].lower() == "cross-env"
    assert results[0]["suspicious"] is True


def test_delimiter_typosquat_express(npm_detector):
    results = npm_detector.detect("ex-press")

    assert len(results) > 0
    assert results[0]["similar_to"].lower() == "express"
    assert results[0]["suspicious"] is True


def test_transposition_reqeusts(pypi_detector):
    results = pypi_detector.detect("reqeusts")

    assert len(results) > 0
    assert results[0]["similar_to"].lower() == "requests"
    assert results[0]["suspicious"] is True


def test_missing_character_expres(npm_detector):
    results = npm_detector.detect("expres")

    assert len(results) > 0
    assert results[0]["similar_to"].lower() == "express"
    assert results[0]["suspicious"] is True


def test_detect_batch(npm_detector, pypi_detector):
    npm_results = npm_detector.detect_batch(["crossenv", "expres", "express"])

    assert [result["suspicious"] for result in npm_results] == [True, True, False]
    assert npm_results[0]["detections"][0]["similar_to"].lower() == "cross-env"
    assert npm_results[1]["detections"][0]["similar_to"].lower() == "express"

    pypi_results = pypi_detector.detect_batch(["requests", "numpy"])

    assert [result["suspicious"] for result in pypi_results] == [False, False]


# ------------------------------------------------------------
# ECOSYSTEM FILTERING
# ------------------------------------------------------------

def test_default_ecosystem_is_npm():
    assert TyposquatDetector.__init__.__defaults__[0] == "npm"


@pytest.mark.parametrize("fixture_name, ecosystem", [
    ("npm_detector", "npm"),
    ("pypi_detector", "pypi"),
])
def test_reference_set_contains_only_its_ecosystem(request, fixture_name, ecosystem):
    detector = request.getfixturevalue(fixture_name)

    assert detector.ecosystem == ecosystem
    assert {package["ecosystem"] for package in detector.packages} == {ecosystem}
    assert len(detector.packages) == len(detector.embeddings) == 5000


@pytest.mark.parametrize("name", ["numppy", "reqeusts"])
def test_pypi_typos_are_not_matched_against_npm_names(npm_detector, name):
    assert npm_detector.detect(name) == []


def test_detections_only_report_the_detector_ecosystem(npm_detector, pypi_detector):
    names = ["crossenv", "expres", "axois", "numppy", "reqeusts", "requets"]

    for detector in (npm_detector, pypi_detector):
        for result in detector.detect_batch(names, top_k=5):
            for detection in result["detections"]:
                assert detection["ecosystem"] == detector.ecosystem


def test_unsupported_ecosystem_raises():
    with pytest.raises(ValueError, match="Unsupported ecosystem 'maven'"):
        TyposquatDetector(ecosystem="maven")


# ------------------------------------------------------------
# REFERENCE DATA FORMAT (NO PICKLE)
# ------------------------------------------------------------

def test_detector_and_builder_never_use_pickle():
    for filename in ("detector.py", "build_embeddings.py"):
        tree = ast.parse(
            (Path(detector_module.__file__).parent / filename).read_text(encoding="utf-8")
        )

        imported = {
            alias.name.split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        } | {
            node.module.split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module
        }

        assert "pickle" not in imported, filename


def test_shipped_reference_data_matches_pinned_model():
    metadata, packages, embeddings = load_reference_data()

    assert metadata["model_name"] == MODEL_NAME
    assert metadata["model_revision"] == MODEL_REVISION
    assert embeddings.dtype == np.float32
    assert embeddings.shape == (len(packages), metadata["embedding_dim"])
    assert metadata["ecosystem_counts"] == {"npm": 5000, "pypi": 5000}


def write_reference_files(directory, packages, embeddings, **metadata_overrides):
    names_file = directory / "reference_names.json"
    embeddings_file = directory / "embeddings.npy"

    save_reference_data(
        packages, embeddings, MODEL_NAME, MODEL_REVISION,
        names_file=names_file, embeddings_file=embeddings_file,
    )

    if metadata_overrides:
        metadata = json.loads(names_file.read_text(encoding="utf-8"))
        metadata.update(metadata_overrides)
        names_file.write_text(json.dumps(metadata), encoding="utf-8")

    return names_file, embeddings_file


SMALL_PACKAGES = [
    {"name": "left-pad", "ecosystem": "npm"},
    {"name": "requests", "ecosystem": "pypi"},
]


def test_save_and_load_round_trip(tmp_path):
    embeddings = np.random.default_rng(0).random((2, 4)).astype(np.float32)

    names_file, embeddings_file = write_reference_files(tmp_path, SMALL_PACKAGES, embeddings)

    metadata, packages, loaded = load_reference_data(names_file, embeddings_file)

    assert packages == SMALL_PACKAGES
    assert np.array_equal(loaded, embeddings)
    assert metadata["ecosystem_counts"] == {"npm": 1, "pypi": 1}
    assert not list(tmp_path.glob("*.tmp"))


def test_object_array_embeddings_are_refused(tmp_path):
    names_file, embeddings_file = write_reference_files(
        tmp_path, SMALL_PACKAGES, np.zeros((2, 4), dtype=np.float32)
    )

    # An .npy holding pickled Python objects must never be loaded.
    np.save(embeddings_file, np.array([{"a": 1}, {"b": 2}], dtype=object), allow_pickle=True)

    with pytest.raises(ValueError, match="allow_pickle=False"):
        load_reference_data(names_file, embeddings_file)


def test_mismatched_model_revision_is_refused(tmp_path):
    names_file, embeddings_file = write_reference_files(
        tmp_path, SMALL_PACKAGES, np.zeros((2, 4), dtype=np.float32),
        model_revision="0" * 40,
    )

    with pytest.raises(ValueError, match="Rebuild them"):
        TyposquatDetector(names_file=names_file, embeddings_file=embeddings_file)


def test_missing_reference_files_raise_with_build_hint(tmp_path):
    with pytest.raises(FileNotFoundError, match="build_embeddings.py"):
        load_reference_data(tmp_path / "missing.json", tmp_path / "missing.npy")


# ------------------------------------------------------------
# PINNED MODEL, NO NETWORK FALLBACK
# ------------------------------------------------------------

def test_model_is_loaded_pinned_and_local_only(monkeypatch):
    calls = []

    def fake_sentence_transformer(*args, **kwargs):
        calls.append((args, kwargs))
        raise OSError("not cached")

    monkeypatch.setattr(detector_module, "SentenceTransformer", fake_sentence_transformer)

    with pytest.raises(ModelNotAvailableError, match="--download-model"):
        load_pinned_model()

    # Exactly one attempt, local cache only: no download fallback.
    assert calls == [
        ((MODEL_NAME,), {"revision": MODEL_REVISION, "local_files_only": True})
    ]


def test_uncached_revision_raises_clear_error():
    with pytest.raises(ModelNotAvailableError, match="not in the local Hugging Face cache"):
        load_pinned_model(revision="0" * 40)


# ------------------------------------------------------------
# PHASE 5: ATTACK TYPES, EXTENDED PATHWAYS, PYPI SEMANTICS
# ------------------------------------------------------------

def suspicious_targets(detector, names, extended=True):
    """
    {name: top target or None}.
    """

    return {
        result["package"]: (result["detections"][0]["similar_to"] if result["suspicious"] else None)
        for result in detector.detect_batch(names, extended_patterns=extended)
    }


def test_legacy_detections_carry_phase5_keys_after_v1_keys(npm_detector):
    detection = npm_detector.detect_batch(["expresss"])[0]["detections"][0]

    assert list(detection)[:10] == list(detector_module.V1_DETECTION_KEYS)
    assert detection["attack_types"] == ["insertion", "repetition"]
    assert detection["edit_operations"] == [{"op": "insert", "position": 5, "from": "", "to": "s"}]
    assert detection["target_rank"] == npm_detector.packages.index(
        next(p for p in npm_detector.packages if p["name"] == "express")
    ) + 1
    assert detection["pathway"] == "legacy"
    assert any("Inserted 's'" in item for item in detection["evidence"])


def test_v1_keys_match_the_v1_schema_and_pipeline():
    from backend.schemas import TyposquatDetection
    from backend.services.scan_pipeline import V1_DETECTION_KEYS as PIPELINE_KEYS

    assert tuple(TyposquatDetection.model_fields) == detector_module.V1_DETECTION_KEYS == PIPELINE_KEYS


def test_default_detect_batch_shape_is_unchanged(npm_detector):
    # The v1 path: no extended pathways, no context, original keys.
    results = npm_detector.detect_batch(["lodash-utils", "rnoment", "lodahs", "lodash"])

    assert [set(result) for result in results] == [{"package", "suspicious", "detections"}] * 4
    assert [result["suspicious"] for result in results] == [False, False, True, False]


def test_extended_pathways_npm_examples(npm_detector):
    targets = suspicious_targets(npm_detector, [
        "lodahs", "expresss", "crossenv", "rnoment", "axois", "reqeust", "lodash-utils", "@typess/node",
    ])

    assert targets == {
        "lodahs": "lodash", "expresss": "express", "crossenv": "cross-env", "rnoment": "moment",
        "axois": "axios", "reqeust": "request", "lodash-utils": "lodash", "@typess/node": "@types/node",
    }


def test_extended_pathway_attack_types(npm_detector):
    by_name = {result["package"]: result for result in npm_detector.detect_batch(
        ["rnoment", "lodash-utils", "babel-core-x", "@typess/node"], extended_patterns=True,
    )}

    assert by_name["rnoment"]["detections"][0]["attack_types"] == ["ascii_lookalike"]
    assert by_name["rnoment"]["detections"][0]["pathway"] == "ascii_lookalike"
    assert by_name["lodash-utils"]["detections"][0]["attack_types"] == ["combosquat"]
    assert by_name["babel-core-x"]["detections"][0]["similar_to"] == "@babel/core"
    assert by_name["babel-core-x"]["detections"][0]["attack_types"] == ["scope_confusion"]
    assert "scope_confusion" in by_name["@typess/node"]["detections"][0]["attack_types"]


def test_legitimate_families_are_not_flagged(npm_detector):
    targets = suspicious_targets(npm_detector, [
        "@babel/preset-env", "lodash.merge", "react-dom", "vite-plugin-inspect",
    ])

    assert set(targets.values()) == {None}


def test_family_members_are_dismissed_not_dropped(npm_detector):
    result = npm_detector.detect_batch(["eslint-plugin-foo"], extended_patterns=True)[0]

    assert result["suspicious"] is False
    assert result["dismissed_detections"][0]["dismissal"]["kind"] == "family_members"
    # The v1 view keeps the original behavior.
    assert result["legacy"]["suspicious"] is True


def test_extended_mode_keeps_the_legacy_view(npm_detector):
    names = ["lodahs", "expresss", "crossenv", "lodash-utils", "rnoment", "react"]
    plain = npm_detector.detect_batch(names)
    extended = npm_detector.detect_batch(names, extended_patterns=True)

    assert [result["legacy"] for result in extended] == plain


def test_non_ascii_names_are_flagged(npm_detector):
    result = npm_detector.detect_batch(["lodаsh"], extended_patterns=True)[0]

    assert result["flags"] == ["non_ascii_name"]
    assert result["suspicious"] is True
    assert "non_ascii_name" in result["detections"][0]["attack_types"]


def test_pypi_examples(pypi_detector):
    targets = suspicious_targets(pypi_detector, [
        "reqeusts", "beautifulsop4", "numpyy", "pandsa", "djang0", "python-requests-utils",
        "types-requests", "pytest-django", "python_dateutil", "flask-login",
    ])

    assert targets == {
        "reqeusts": "requests", "beautifulsop4": "beautifulsoup4", "numpyy": "numpy", "pandsa": "pandas",
        "djang0": "django", "python-requests-utils": "requests",
        "types-requests": None, "pytest-django": None, "python_dateutil": None, "flask-login": None,
    }


def test_pypi_delimiter_variants_are_the_same_project(pypi_detector):
    # PEP 503: python_dateutil / Python.DateUtil are python-dateutil.
    for mode in (False, True):
        results = pypi_detector.detect_batch(["python_dateutil", "Python.DateUtil", "PYTHON-DATEUTIL"],
                                             extended_patterns=mode)

        assert [result["suspicious"] for result in results] == [False, False, False]
        assert all(not result["detections"] for result in results)


def test_sibling_shares_the_model_and_matrix(npm_detector):
    pypi = npm_detector.sibling("pypi")

    assert pypi.model is npm_detector.model
    assert pypi.reference_data is npm_detector.reference_data
    assert {package["ecosystem"] for package in pypi.packages} == {"pypi"}
    assert len(pypi.packages) == 5000
