import json
import pytest

from dependency_parser import parse_package_json


def test_valid_package_json(tmp_path):
    """
    Test normal package.json parsing.
    """

    package_file = tmp_path / "package.json"

    package_data = {
        "name": "test-project",
        "version": "1.0.0",
        "dependencies": {
            "express": "^4.18.2",
            "axios": "^1.6.0"
        },
        "devDependencies": {
            "jest": "^29.7.0"
        }
    }

    package_file.write_text(
        json.dumps(package_data),
        encoding="utf-8"
    )

    result = parse_package_json(package_file)

    assert result["package_name"] == "test-project"
    assert result["dependencies"] == ["express", "axios"]
    assert result["dev_dependencies"] == ["jest"]
    assert result["all_dependencies"] == [
        "express",
        "axios",
        "jest"
    ]


def test_only_production_dependencies(tmp_path):
    """
    Test package.json containing only production dependencies.
    """

    package_file = tmp_path / "package.json"

    package_data = {
        "name": "production-project",
        "dependencies": {
            "express": "^4.18.2",
            "lodash": "^4.17.21"
        }
    }

    package_file.write_text(
        json.dumps(package_data),
        encoding="utf-8"
    )

    result = parse_package_json(package_file)

    assert result["dependencies"] == [
        "express",
        "lodash"
    ]

    assert result["dev_dependencies"] == []

    assert result["all_dependencies"] == [
        "express",
        "lodash"
    ]


def test_only_dev_dependencies(tmp_path):
    """
    Test package.json containing only development dependencies.
    """

    package_file = tmp_path / "package.json"

    package_data = {
        "name": "development-project",
        "devDependencies": {
            "pytest": "^8.0.0",
            "eslint": "^8.0.0"
        }
    }

    package_file.write_text(
        json.dumps(package_data),
        encoding="utf-8"
    )

    result = parse_package_json(package_file)

    assert result["dependencies"] == []

    assert result["dev_dependencies"] == [
        "pytest",
        "eslint"
    ]

    assert result["all_dependencies"] == [
        "pytest",
        "eslint"
    ]


def test_no_dependencies(tmp_path):
    """
    Test package.json with no dependencies.
    """

    package_file = tmp_path / "package.json"

    package_data = {
        "name": "empty-project",
        "version": "1.0.0"
    }

    package_file.write_text(
        json.dumps(package_data),
        encoding="utf-8"
    )

    result = parse_package_json(package_file)

    assert result["package_name"] == "empty-project"
    assert result["dependencies"] == []
    assert result["dev_dependencies"] == []
    assert result["all_dependencies"] == []


def test_duplicate_dependencies_are_removed(tmp_path):
    """
    Test that duplicate dependency names are removed
    from all_dependencies.
    """

    package_file = tmp_path / "package.json"

    package_data = {
        "name": "duplicate-project",
        "dependencies": {
            "express": "^4.18.2",
            "axios": "^1.6.0"
        },
        "devDependencies": {
            "express": "^4.18.2",
            "jest": "^29.7.0"
        }
    }

    package_file.write_text(
        json.dumps(package_data),
        encoding="utf-8"
    )

    result = parse_package_json(package_file)

    assert result["all_dependencies"] == [
        "express",
        "axios",
        "jest"
    ]

    assert len(result["all_dependencies"]) == 3


def test_missing_file():
    """
    Test that a missing package.json raises FileNotFoundError.
    """

    with pytest.raises(FileNotFoundError):
        parse_package_json(
            "file_that_does_not_exist.json"
        )


def test_invalid_json(tmp_path):
    """
    Test that invalid JSON raises ValueError.
    """

    package_file = tmp_path / "invalid.json"

    package_file.write_text(
        "{ invalid json content ",
        encoding="utf-8"
    )

    with pytest.raises(ValueError, match="Invalid JSON"):
        parse_package_json(package_file)


def test_dependencies_must_be_object(tmp_path):
    """
    Test invalid dependencies format.
    """

    package_file = tmp_path / "package.json"

    package_data = {
        "name": "invalid-project",
        "dependencies": [
            "express",
            "axios"
        ]
    }

    package_file.write_text(
        json.dumps(package_data),
        encoding="utf-8"
    )

    with pytest.raises(
        ValueError,
        match="'dependencies' must be a JSON object"
    ):
        parse_package_json(package_file)


def test_dev_dependencies_must_be_object(tmp_path):
    """
    Test invalid devDependencies format.
    """

    package_file = tmp_path / "package.json"

    package_data = {
        "name": "invalid-project",
        "devDependencies": [
            "jest",
            "eslint"
        ]
    }

    package_file.write_text(
        json.dumps(package_data),
        encoding="utf-8"
    )

    with pytest.raises(
        ValueError,
        match="'devDependencies' must be a JSON object"
    ):
        parse_package_json(package_file)