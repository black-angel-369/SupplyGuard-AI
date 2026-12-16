import json

import pytest

from package_lock_parser import (
    parse_package_lock,
    parse_package_lock_bytes,
    parse_package_lock_data,
    print_dependency_tree,
)


def write_lockfile(directory, content):
    """
    Write raw bytes or a JSON-serializable object to
    directory/package-lock.json and return the path.
    """

    path = directory / "package-lock.json"

    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(json.dumps(content), encoding="utf-8")

    return path


def test_missing_packages_section_raises(tmp_path):

    path = write_lockfile(tmp_path, {
        "name": "demo",
        "lockfileVersion": 3,
    })

    with pytest.raises(ValueError, match="missing the 'packages' section"):
        parse_package_lock(path)


@pytest.mark.parametrize("packages", [
    {},
    {"": {"name": "demo", "version": "1.0.0"}},
    {"": {"name": "demo"}, "node_modules/broken": "not-an-object"},
])
def test_no_installed_packages_raises(tmp_path, packages):

    path = write_lockfile(tmp_path, {
        "name": "demo",
        "lockfileVersion": 3,
        "packages": packages,
    })

    with pytest.raises(ValueError, match="does not contain any installed packages"):
        parse_package_lock(path)


def test_invalid_utf8_raises_clean_message(tmp_path):

    path = write_lockfile(
        tmp_path,
        b'{"name": "\xff\xfe", "lockfileVersion": 3, "packages": {}}',
    )

    with pytest.raises(ValueError) as exc_info:
        parse_package_lock(path)

    message = str(exc_info.value)

    assert message.startswith("package-lock.json is not valid UTF-8 text.")
    assert "codec" not in message
    assert "0xff" not in message


def test_single_installed_package_parses(tmp_path):

    path = write_lockfile(tmp_path, {
        "name": "demo",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo", "dependencies": {"left-pad": "^1.3.0"}},
            "node_modules/left-pad": {"version": "1.3.0"},
        },
    })

    result = parse_package_lock(path)

    assert list(result["dependencies"]) == ["node_modules/left-pad"]
    assert result["package_metadata"]["node_modules/left-pad"]["direct"] is True


def test_optional_and_peer_dependencies_are_parsed(tmp_path):

    path = write_lockfile(tmp_path, {
        "name": "demo",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo", "dependencies": {"app": "^1.0.0"}},
            "node_modules/app": {
                "version": "1.0.0",
                "dependencies": {"prod-dep": "^1.0.0"},
                "optionalDependencies": {"fsevents": "^2.0.0"},
                "peerDependencies": {"react": ">=18"},
            },
            "node_modules/prod-dep": {"version": "1.0.0"},
            "node_modules/leaf": {
                "version": "1.0.0",
                "optionalDependencies": "not-an-object",
            },
        },
    })

    result = parse_package_lock(path)

    app = result["dependencies"]["node_modules/app"]

    assert app["dependencies"] == ["prod-dep"]
    assert app["optional_dependencies"] == ["fsevents"]
    assert app["peer_dependencies"] == ["react"]

    leaf = result["dependencies"]["node_modules/leaf"]

    assert leaf["optional_dependencies"] == []
    assert leaf["peer_dependencies"] == []


def small_lockfile(package_count):

    packages = {"": {"name": "demo"}}

    for index in range(package_count):
        packages[f"node_modules/pkg-{index}"] = {"version": "1.0.0"}

    return {"name": "demo", "lockfileVersion": 3, "packages": packages}


def test_bytes_and_data_match_file_parsing(tmp_path):

    lockfile = small_lockfile(2)
    path = write_lockfile(tmp_path, lockfile)

    from_file = parse_package_lock(path)
    from_bytes = parse_package_lock_bytes(path.read_bytes())
    from_data = parse_package_lock_data(lockfile)

    assert from_file == from_bytes == from_data


def test_bytes_invalid_utf8_raises_clean_message():

    with pytest.raises(ValueError, match="not valid UTF-8 text"):
        parse_package_lock_bytes(b'{"name": "\xff"}')


def test_bytes_invalid_json_raises():

    with pytest.raises(ValueError, match="Invalid package-lock.json"):
        parse_package_lock_bytes(b'{"lockfileVersion": 3,')


def test_max_packages_limit():

    assert len(parse_package_lock_data(small_lockfile(3), max_packages=3)["dependencies"]) == 3

    with pytest.raises(ValueError, match="lists 4 packages, which exceeds the limit of 3"):
        parse_package_lock_data(small_lockfile(4), max_packages=3)


def test_max_packages_none_means_unlimited():

    result = parse_package_lock_data(small_lockfile(50), max_packages=None)

    assert len(result["dependencies"]) == 50


def test_security_metadata_is_recorded():

    result = parse_package_lock_data({
        "name": "demo",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "demo", "dependencies": {"native": "^1.0.0"}},
            "node_modules/native": {
                "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/native/-/native-1.0.0.tgz",
                "integrity": "sha512-abc",
                "hasInstallScript": True,
                "license": "MIT",
                "bin": {"native": "bin/native.js"},
                "engines": {"node": ">=18", "npm": 9},
            },
            "node_modules/plain": {
                "version": "1.0.0",
                "hasInstallScript": "true",
                "license": {"type": "MIT"},
                "bin": "",
                "engines": ["node >= 0.8"],
            },
        },
    })

    native = result["package_metadata"]["node_modules/native"]

    assert native["resolved"] == "https://registry.npmjs.org/native/-/native-1.0.0.tgz"
    assert native["integrity"] == "sha512-abc"
    assert native["has_install_script"] is True
    assert native["license"] == "MIT"
    assert native["has_bin"] is True
    assert native["engines"] == {"node": ">=18"}

    # Malformed values fall back instead of being passed through.
    plain = result["package_metadata"]["node_modules/plain"]

    assert plain["has_install_script"] is False
    assert plain["license"] is None
    assert plain["has_bin"] is False
    assert plain["engines"] == {}


def test_bin_path_string_counts_as_present():

    result = parse_package_lock_data({
        "lockfileVersion": 3,
        "packages": {"node_modules/tool": {"version": "1.0.0", "bin": "cli.js"}},
    })

    assert result["package_metadata"]["node_modules/tool"]["has_bin"] is True


def test_lockfile_version_2_is_rejected():

    with pytest.raises(ValueError, match="supports version 3 only"):
        parse_package_lock_data({
            "lockfileVersion": 2,
            "packages": {"node_modules/a": {"version": "1.0.0"}},
        })


def main():
    lockfile_path = (
        "../../dependency_test/package-lock.json"
    )

    result = parse_package_lock(lockfile_path)

    print_dependency_tree(result)


if __name__ == "__main__":
    main()
