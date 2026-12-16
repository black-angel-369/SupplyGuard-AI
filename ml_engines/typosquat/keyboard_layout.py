"""
Static QWERTY keyboard layout for keyboard-adjacency evidence.

Each key gets an (x, y) position with the usual row stagger (the
"q" row starts half a key to the right of the digit row, "a" a
quarter key further, "z" half a key further). Two keys are adjacent
when they are on the same or a neighboring row and less than 1.1 key
widths apart horizontally (direct neighbors and diagonals).

Only lower-case ASCII letters, digits and "-" are covered; package
names are compared lower-cased.
"""

ROWS = (
    ("1234567890-", 0.0),
    ("qwertyuiop", 0.5),
    ("asdfghjkl", 0.75),
    ("zxcvbnm", 1.25),
)

POSITIONS = {
    key: (offset + column, row)
    for row, (keys, offset) in enumerate(ROWS)
    for column, key in enumerate(keys)
}


def _neighbors(key: str) -> frozenset:

    x, y = POSITIONS[key]

    return frozenset(
        other
        for other, (ox, oy) in POSITIONS.items()
        if other != key and abs(oy - y) <= 1 and abs(ox - x) < 1.1
    )


ADJACENT = {key: _neighbors(key) for key in POSITIONS}


def is_adjacent(first: str, second: str) -> bool:
    """
    True if two single characters are neighboring QWERTY keys.
    """

    first, second = first.lower(), second.lower()

    return first in ADJACENT and second in ADJACENT[first]
