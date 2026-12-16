import pytest

from ml_engines.common.ecosystem import (
    Ecosystem,
    PackageRef,
    normalize_name,
    to_ecosystem,
)


@pytest.mark.parametrize("name, expected", [
    ("Django", "django"),
    ("typing_extensions", "typing-extensions"),
    ("zope.interface", "zope-interface"),
    ("Foo__Bar--baz..Qux", "foo-bar-baz-qux"),
    ("a", "a"),
])
def test_pypi_names_follow_pep_503(name, expected):

    assert normalize_name("pypi", name) == expected


@pytest.mark.parametrize("name", ["express", "@types/node", "JSONStream"])
def test_npm_names_are_unchanged(name):

    assert normalize_name(Ecosystem.NPM, name) == name


@pytest.mark.parametrize("ecosystem, name", [
    ("pypi", ""),
    ("pypi", "-leading"),
    ("pypi", "has space"),
    ("pypi", "semi;colon"),
    ("npm", " padded "),
    ("npm", "bad\x00name"),
    ("npm", "x" * 215),
    ("npm", None),
])
def test_invalid_names_are_rejected(ecosystem, name):

    with pytest.raises(ValueError):
        normalize_name(ecosystem, name)


def test_unknown_ecosystem_is_rejected():

    with pytest.raises(ValueError, match="Unknown ecosystem"):
        to_ecosystem("cargo")


def test_package_ref_key_uses_normalized_name():

    ref = PackageRef("pypi", "Typing_Extensions", "4.12.2")

    assert ref.ecosystem is Ecosystem.PYPI
    assert ref.name == "Typing_Extensions"
    assert ref.key == "pypi::typing-extensions@4.12.2"


def test_package_ref_validates():

    with pytest.raises(ValueError):
        PackageRef("npm", "express", "")

    with pytest.raises(ValueError):
        PackageRef("pypi", "not valid!", "1.0")
