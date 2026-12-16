import pytest

from ml_engines.package_acquisition.names import (
    InvalidPackageName,
    downloads_path,
    pypi_path,
    registry_path,
    tarball_basename,
    validate_npm_name,
    validate_pypi_name,
)


@pytest.mark.parametrize("name", [
    "express",
    "lodash.merge",
    "@babel/core",
    "@types/node",
    "a",
    "-",
    "~tilde",
    "x" * 214,
    "@scope/" + "y" * 207,
])
def test_valid_npm_names(name):

    assert validate_npm_name(name) == name


@pytest.mark.parametrize("name", [
    "",
    "../evil",
    "a/../b",
    "a/b",
    "@scope/a/b",
    "@scope/..",
    "..",
    ".hidden",
    "_private",
    "@scope/.x",
    "Express",
    "JSONStream",
    "has space",
    "tab\tname",
    "new\nline",
    "nul\x00",
    "back\\slash",
    "x" * 215,
    "percent%2f",
    "colon:name",
    "@/empty-scope",
    "@scope/",
    None,
    42,
])
def test_invalid_npm_names(name):

    with pytest.raises(InvalidPackageName):
        validate_npm_name(name)


def test_legacy_uppercase_names_are_allowed_only_in_legacy_mode():

    assert validate_npm_name("JSONStream", legacy=True) == "JSONStream"

    with pytest.raises(InvalidPackageName):
        validate_npm_name("@Scope/x", legacy=True)

    with pytest.raises(InvalidPackageName):
        validate_npm_name("../Evil", legacy=True)


def test_error_message_does_not_repeat_the_name():

    with pytest.raises(InvalidPackageName) as exc_info:
        validate_npm_name("evil name with SECRET")

    assert "SECRET" not in str(exc_info.value)


def test_registry_path_encodes_scope():

    assert registry_path("@babel/core") == "@babel%2Fcore"
    assert registry_path("express") == "express"

    with pytest.raises(InvalidPackageName):
        registry_path("../../etc/passwd")


def test_tarball_basename_and_downloads_path():

    assert tarball_basename("@babel/core") == "core"
    assert tarball_basename("lodash") == "lodash"
    assert downloads_path("@babel/core") == "@babel/core"


@pytest.mark.parametrize("name, expected", [
    ("Requests", "requests"),
    ("typing_extensions", "typing-extensions"),
    ("zope.interface", "zope-interface"),
])
def test_pypi_names_are_normalized(name, expected):

    assert validate_pypi_name(name) == expected
    assert pypi_path(name) == expected


@pytest.mark.parametrize("name", ["", "../x", "a/b", "has space", "-x", "x" * 201, None])
def test_invalid_pypi_names(name):

    with pytest.raises(InvalidPackageName):
        validate_pypi_name(name)
