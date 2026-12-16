import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import ReviewRequiredBanner from "./ReviewRequiredBanner";
import { removedVersions } from "../utils/registryState";

function removedFinding(name, version, state = "installed_not_in_registry", ecosystem = "npm") {
    return {
        id: `${name}-${version}`,
        ecosystem,
        engine: "maintainer",
        package: name,
        version,
        category: "deprecated_or_unpublished",
        status: "observed",
        evidence: [{ kind: "registry_metadata", data: { version, state } }],
    };
}

describe("ReviewRequiredBanner", () => {
    it("lists removed versions and not-analyzed packages (event-stream regression)", () => {
        const model = {
            findings: [
                removedFinding("event-stream", "3.3.6"),
                removedFinding("event-stream", "3.3.6"),
                removedFinding("node-ipc", "10.1.1", "unpublished"),
                { ...removedFinding("lodash", "4.17.21", "deprecated") },
                { ...removedFinding("debug", "4.3.5"), engine: "behavioral" },
            ],
            packages: [
                { package: "event-stream", version: "3.3.6", status: "not_analyzed" },
                { package: "express", version: "4.18.2", status: "analyzed" },
            ],
        };

        render(<ReviewRequiredBanner model={model} />);

        expect(screen.getByTestId("review-required-banner")).toHaveAttribute("role", "alert");
        expect(screen.getByTestId("removed-versions")).toHaveTextContent("2 package version(s)");
        expect(screen.getByTestId("removed-versions")).toHaveTextContent("event-stream@3.3.6, node-ipc@10.1.1");
        expect(screen.getByTestId("removed-versions")).not.toHaveTextContent("lodash");
        expect(screen.getByTestId("not-analyzed-packages")).toHaveTextContent("1 package(s) could not be analyzed");
        expect(screen.getByTestId("not-analyzed-packages")).toHaveTextContent("not the same as low risk");
    });

    it("renders nothing when every package was analyzed and nothing was removed", () => {
        const { container } = render(
            <ReviewRequiredBanner model={{ findings: [], packages: [{ package: "a", version: "1.0.0", status: "analyzed" }] }} />,
        );

        expect(container).toBeEmptyDOMElement();
    });

    it("shortens long lists and renders names as text", () => {
        const findings = Array.from({ length: 7 }, (_, index) => removedFinding(`<b>p${index}</b>`, "1.0.0"));

        render(<ReviewRequiredBanner model={{ findings, packages: [] }} />);

        const item = screen.getByTestId("removed-versions");
        expect(item).toHaveTextContent("and 2 more");
        expect(item.querySelector("b")).toBeNull();
        expect(removedVersions(findings)).toHaveLength(7);
    });
});
