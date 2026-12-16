/*
 * Character alignment of a candidate name and its target (Levenshtein
 * with backtrace, adjacent transposition as one step). Returns, for
 * each string, segments [{text, changed}] so the UI can highlight the
 * differing characters as React spans. Computed client-side for
 * display only; the backend's own edit_operations are shown as text.
 */
export function alignNames(candidate, target) {
    const a = Array.from(String(candidate || ""));
    const b = Array.from(String(target || ""));
    const rows = a.length + 1;
    const cols = b.length + 1;
    const cost = Array.from({ length: rows }, () => new Array(cols).fill(0));

    for (let i = 0; i < rows; i += 1) cost[i][0] = i;
    for (let j = 0; j < cols; j += 1) cost[0][j] = j;

    for (let i = 1; i < rows; i += 1) {
        for (let j = 1; j < cols; j += 1) {
            const same = a[i - 1] === b[j - 1] ? 0 : 1;

            cost[i][j] = Math.min(cost[i - 1][j] + 1, cost[i][j - 1] + 1, cost[i - 1][j - 1] + same);

            if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
                cost[i][j] = Math.min(cost[i][j], cost[i - 2][j - 2] + 1);
            }
        }
    }

    const changedA = new Array(a.length).fill(false);
    const changedB = new Array(b.length).fill(false);
    let i = a.length;
    let j = b.length;

    while (i > 0 || j > 0) {
        if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1] && cost[i][j] === cost[i - 2][j - 2] + 1 && a[i - 1] !== b[j - 1]) {
            changedA[i - 1] = changedA[i - 2] = changedB[j - 1] = changedB[j - 2] = true;
            i -= 2;
            j -= 2;
        } else if (i > 0 && j > 0 && cost[i][j] === cost[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)) {
            if (a[i - 1] !== b[j - 1]) {
                changedA[i - 1] = true;
                changedB[j - 1] = true;
            }

            i -= 1;
            j -= 1;
        } else if (i > 0 && cost[i][j] === cost[i - 1][j] + 1) {
            changedA[i - 1] = true;
            i -= 1;
        } else {
            changedB[j - 1] = true;
            j -= 1;
        }
    }

    const segments = (chars, changed) => {
        const result = [];

        chars.forEach((char, index) => {
            const last = result[result.length - 1];

            if (last && last.changed === changed[index]) {
                last.text += char;
            } else {
                result.push({ text: char, changed: changed[index] });
            }
        });

        return result;
    };

    return {
        candidate: segments(a, changedA),
        target: segments(b, changedB),
        distance: cost[a.length][b.length],
    };
}
