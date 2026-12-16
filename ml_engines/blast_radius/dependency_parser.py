import json
from pathlib import Path


def parse_package_json(file_path):
    """
    Parse a package.json file and extract dependencies
    and devDependencies.

    Returns:
        dict: {
            "package_name": str,
            "dependencies": list[str],
            "dev_dependencies": list[str],
            "all_dependencies": list[str]
        }
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            f"package.json file not found: {file_path}"
        )

    if path.suffix.lower() != ".json":
        raise ValueError(
            "Input file must be a JSON file."
        )

    try:
        with path.open("r", encoding="utf-8") as file:
            data = json.load(file)

    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Invalid JSON file: {exc}"
        ) from exc

    if not isinstance(data, dict):
        raise ValueError(
            "package.json must contain a JSON object."
        )

    package_name = data.get("name", "unknown-project")

    dependencies = data.get("dependencies", {})
    dev_dependencies = data.get("devDependencies", {})

    if not isinstance(dependencies, dict):
        raise ValueError(
            "'dependencies' must be a JSON object."
        )

    if not isinstance(dev_dependencies, dict):
        raise ValueError(
            "'devDependencies' must be a JSON object."
        )

    dependency_names = list(dependencies.keys())
    dev_dependency_names = list(dev_dependencies.keys())

    all_dependencies = list(
        dict.fromkeys(
            dependency_names + dev_dependency_names
        )
    )

    return {
        "package_name": package_name,
        "dependencies": dependency_names,
        "dev_dependencies": dev_dependency_names,
        "all_dependencies": all_dependencies,
    }


def print_package_summary(result):
    """
    Display parsed package information.
    """

    print("=" * 70)
    print("SupplyGuard - package.json Dependency Parser")
    print("=" * 70)

    print(f"\n[+] Project Name: {result['package_name']}")

    print("\n[+] Production Dependencies")
    print("-" * 70)

    if result["dependencies"]:
        for dependency in result["dependencies"]:
            print(f"    - {dependency}")
    else:
        print("    None")

    print("\n[+] Development Dependencies")
    print("-" * 70)

    if result["dev_dependencies"]:
        for dependency in result["dev_dependencies"]:
            print(f"    - {dependency}")
    else:
        print("    None")

    print("\n[+] Total Unique Dependencies")
    print("-" * 70)
    print(f"    {len(result['all_dependencies'])}")

    print("\n" + "=" * 70)


if __name__ == "__main__":
    print("SupplyGuard package.json parser module")
    print("Import this module to parse a package.json file.")