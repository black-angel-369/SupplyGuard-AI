import json
import requests


PYPI_URL = (
    "https://hugovk.github.io/top-pypi-packages/"
    "top-pypi-packages-30-days.min.json"
)

NPM_URL = (
    "https://raw.githubusercontent.com/"
    "wooorm/npm-high-impact/main/lib/top.js"
)

PYPI_OUTPUT = "top5000_pypi.txt"
NPM_OUTPUT = "top5000_npm.txt"


def download_json(url):
    proxies = {
        "http": None,
        "https": None,
    }
    response = requests.get(url, timeout=60, proxies=proxies)
    response.raise_for_status()
    return response.json()


def build_pypi_list():
    print("[+] Downloading PyPI ranking...")

    data = download_json(PYPI_URL)

    packages = [
        item["project"]
        for item in data["rows"][:5000]
    ]

    with open(PYPI_OUTPUT, "w", encoding="utf-8") as file:
        file.write("\n".join(packages))

    print(f"[+] PyPI packages saved: {len(packages)}")


def build_npm_list():
    print("[+] Downloading npm download-count dataset...")

    proxies = {"http": None, "https": None}
    response = requests.get(NPM_URL, timeout=60, proxies=proxies)
    response.raise_for_status()

    packages = []
    for line in response.text.splitlines():
        line = line.strip()
        if line.startswith("'") and line.endswith("',"):
            packages.append(line[1:-2])
        elif line.startswith("'") and line.endswith("'"):
            packages.append(line[1:-1])

    packages = packages[:5000]

    with open(NPM_OUTPUT, "w", encoding="utf-8") as file:
        file.write("\n".join(packages))

    print(f"[+] npm packages saved: {len(packages)}")


if __name__ == "__main__":
    print("=" * 60)
    print("SupplyGuard - Package List Builder")
    print("=" * 60)

    build_pypi_list()
    build_npm_list()

    print("=" * 60)
    print("[+] Package list generation completed!")
    print("=" * 60)