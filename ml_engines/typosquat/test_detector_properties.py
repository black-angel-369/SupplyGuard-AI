"""
Phase 10 performance change: within_edit_distance (banded, early exit)
must give exactly the same answer as the original full Levenshtein
distance for every pair and limit. No model is loaded.
"""

from hypothesis import given, settings
from hypothesis import strategies as st

from detector import TyposquatDetector, within_edit_distance

FULL = object.__new__(TyposquatDetector)

NAMES = st.text(alphabet="abcdeflmnorst-._@/01", max_size=14)


@settings(max_examples=2000, deadline=None)
@given(NAMES, NAMES, st.integers(0, 4))
def test_banded_check_matches_full_distance(first, second, limit):

    expected = FULL._levenshtein_distance(first, second) <= limit

    assert within_edit_distance(first, second, limit) == expected


def test_examples():

    assert within_edit_distance("express", "expresss", 2)
    assert within_edit_distance("lodash", "lodahs", 2)
    assert not within_edit_distance("react", "angular", 2)
    assert within_edit_distance("abc", "abc", 0)
    assert not within_edit_distance("abc", "abcdef", 2)
