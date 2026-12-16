// Prevent package metadata from being interpreted as HTML.
// Used for DependencyGraph tooltips, which react-force-graph-2d
// inserts as raw HTML.
export const escapeHtml = (value) => {
    return String(value ?? "").replace(/[&<>"']/g, (char) => {
        const entities = {
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;",
        };

        return entities[char];
    });
};
