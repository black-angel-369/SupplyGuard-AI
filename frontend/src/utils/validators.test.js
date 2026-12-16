import { describe, expect, it } from "vitest";
import { isValidNpmName, validateNpmName, validateNpmVersion } from "./npmName";
import { isValidPypiName, normalizePypiName, validatePypiName, validatePypiVersion } from "./pypiName";
import { classifyFilename, validateSelection } from "./scanFiles";
import { alignNames } from "./nameDiff";

describe("npm names (mirror of names.py::validate_npm_name)", () => {
    it.each(["express", "@babel/core", "lodash.merge", "cross-env", "a", "x~y", "JSONStream", "event-stream"])(
        "accepts %j",
        (name) => {
            expect(isValidNpmName(name)).toBe(true);
        }
    );

    it.each([
        ["", "Enter an npm package name"],
        [".hidden", "Not a valid"],
        ["_private", "Not a valid"],
        ["../etc/passwd", "path components"],
        ["a/b", "path components"],
        ["@scope/a/b", "path components"],
        ["has space", "Not a valid"],
        ["a\\b", "path components"],
        ["@Scope/pkg", "Not a valid"],
        ["x".repeat(215), "at most 214"],
    ])("rejects %j", (name, message) => {
        expect(validateNpmName(name)).toContain(message);
    });

    it("rejects uppercase only when legacy names are not allowed", () => {
        expect(isValidNpmName("JSONStream", { legacy: false })).toBe(false);
    });

    it("never repeats the name in the message", () => {
        expect(validateNpmName("<script>")).not.toContain("<script>");
    });

    it.each(["1.2.3", "0.0.1-beta.1", "3.3.6", "1.0.0+build.5"])("accepts version %j", (version) => {
        expect(validateNpmVersion(version)).toBe("");
    });

    it.each(["latest", "^1.2.3", "1.2", "01.2.3", ""])("rejects version %j", (version) => {
        expect(validateNpmVersion(version)).not.toBe("");
    });
});

describe("PyPI names (PEP 508, mirror of validate_pypi_name)", () => {
    it.each(["requests", "Requests_OAuthlib", "zope.interface", "a", "A1", "python-dateutil"])("accepts %j", (name) => {
        expect(isValidPypiName(name)).toBe(true);
    });

    it.each(["", "-leading", "trailing-", "not a name!", " padded", "x".repeat(201), "na\u0007me", "ünicode"])(
        "rejects %j",
        (name) => {
            expect(validatePypiName(name)).not.toBe("");
        }
    );

    it("normalizes like PEP 503", () => {
        expect(normalizePypiName("Requests_OAuthlib")).toBe("requests-oauthlib");
        expect(normalizePypiName("zope..interface")).toBe("zope-interface");
    });

    it.each(["1.0", "2.32.3", "1.0rc1", "2024.8.30", "1!2.0", "1.0.post1", "1.0.dev3"])("accepts version %j", (version) => {
        expect(validatePypiVersion(version)).toBe("");
    });

    it.each(["one", "1.0 beta", "", ">=1.0"])("rejects version %j", (version) => {
        expect(validatePypiVersion(version)).not.toBe("");
    });
});

describe("upload names (mirror of scan_inputs.classify_filename)", () => {
    it.each([
        ["package-lock.json", "npm", "lockfile"],
        ["Package-Lock.json", "npm", "lockfile"],
        ["uv.lock", "pypi", "lockfile"],
        ["poetry.lock", "pypi", "lockfile"],
        ["Pipfile.lock", "pypi", "lockfile"],
        ["requirements.txt", "pypi", "lockfile"],
        ["requirements-dev.txt", "pypi", "lockfile"],
        ["requirements/prod.txt", "pypi", "lockfile"],
        ["pyproject.toml", "pypi", "manifest"],
        ["Pipfile", "pypi", "manifest"],
    ])("routes %j to %s %s", (name, ecosystem, role) => {
        expect(classifyFilename(name)).toMatchObject({ ecosystem, role });
    });

    it.each(["package.json", "yarn.lock", "requirements.in", "setup.py", "package-lock.json.bak"])("rejects %j", (name) => {
        expect(classifyFilename(name)).toBeNull();
    });

    const file = (name, size = 10) => ({ name, size });

    it("accepts a mixed npm + PyPI selection", () => {
        const { files, errors } = validateSelection([file("package-lock.json"), file("uv.lock"), file("pyproject.toml")]);

        expect(errors).toEqual([]);
        expect(files.map((item) => item.info.ecosystem)).toEqual(["npm", "pypi", "pypi"]);
    });

    it("rejects two lockfiles of one ecosystem, a lone manifest, too many files and empty files", () => {
        expect(validateSelection([file("uv.lock"), file("poetry.lock")]).errors[0]).toContain("at most one Python lockfile");
        expect(validateSelection([file("pyproject.toml")]).errors.join(" ")).toContain("only used together with a Python lockfile");
        expect(validateSelection(Array.from({ length: 6 }, (_, i) => file(`requirements-${i}.txt`))).errors.join(" ")).toContain("at most 5 files");
        expect(validateSelection([file("package-lock.json", 0)]).errors[0]).toContain("is empty");
    });
});

describe("name diff", () => {
    it("marks the omitted delimiter of crossenv vs cross-env", () => {
        const aligned = alignNames("crossenv", "cross-env");

        expect(aligned.distance).toBe(1);
        expect(aligned.target).toEqual([
            { text: "cross", changed: false },
            { text: "-", changed: true },
            { text: "env", changed: false },
        ]);
        expect(aligned.candidate.every((part) => !part.changed)).toBe(true);
    });

    it("marks a transposition as one edit", () => {
        const aligned = alignNames("reqeusts", "requests");

        expect(aligned.distance).toBe(1);
        expect(aligned.candidate.filter((part) => part.changed).map((part) => part.text).join("")).toBe("eu");
    });
});
