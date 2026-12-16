from pathlib import Path
from dependency_parser import parse_package_json, print_package_summary


if __name__ == "__main__":

    sample_file = Path(__file__).resolve().parent / "sample_package.json"

    result = parse_package_json(sample_file)

    print_package_summary(result)