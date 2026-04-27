from zxcvbn import scoring
from . import adjacency_graphs
import re
import functools
import copy

from zxcvbn.scoring import most_guessable_match_sequence


def build_ranked_dict(ordered_list):
    return {word: idx for idx, word in enumerate(ordered_list, 1)}

RANKED_DICTIONARIES = None

def get_ranked_dictionaries():
    """
    Lazy-load large dictionary data set.
    Return global _RANKED_DICTIONARIES, ensuring it is built only once.
    """
    pass


def ensure_ranked_dictionaries(func):
    """Decorator to ensure _ranked_dictionaries argument is always populated."""
    pass


@ensure_ranked_dictionaries
def add_frequency_lists(frequency_lists_, *, _ranked_dictionaries):
    pass


GRAPHS = {
    'qwerty': adjacency_graphs.ADJACENCY_GRAPHS['qwerty'],
    'dvorak': adjacency_graphs.ADJACENCY_GRAPHS['dvorak'],
    'keypad': adjacency_graphs.ADJACENCY_GRAPHS['keypad'],
    'mac_keypad': adjacency_graphs.ADJACENCY_GRAPHS['mac_keypad'],
}

L33T_TABLE = {
    'a': ['4', '@'],
    'b': ['8'],
    'c': ['(', '{', '[', '<'],
    'e': ['3'],
    'g': ['6', '9'],
    'i': ['1', '!', '|'],
    'l': ['1', '|', '7'],
    'o': ['0'],
    's': ['$', '5'],
    't': ['+', '7'],
    'x': ['%'],
    'z': ['2'],
}

REGEXEN = {
    'recent_year': re.compile(r'19\d\d|200\d|201\d'),
}

DATE_MAX_YEAR = 2050
DATE_MIN_YEAR = 1000
DATE_SPLITS = {
    4: [  # for length-4 strings, eg 1191 or 9111, two ways to split:
        [1, 2],  # 1 1 91 (2nd split starts at index 1, 3rd at index 2)
        [2, 3],  # 91 1 1
    ],
    5: [
        [1, 3],  # 1 11 91
        [2, 3],  # 11 1 91
    ],
    6: [
        [1, 2],  # 1 1 1991
        [2, 4],  # 11 11 91
        [4, 5],  # 1991 1 1
    ],
    7: [
        [1, 3],  # 1 11 1991
        [2, 3],  # 11 1 1991
        [4, 5],  # 1991 1 11
        [4, 6],  # 1991 11 1
    ],
    8: [
        [2, 4],  # 11 11 1991
        [4, 6],  # 1991 11 11
    ],
}


# omnimatch -- perform all matches
@ensure_ranked_dictionaries
def omnimatch(password, _ranked_dictionaries=None, user_inputs=[]):
    if _ranked_dictionaries is not None and user_inputs:
        _ranked_dictionaries = copy.copy(_ranked_dictionaries)
        _ranked_dictionaries['user_inputs'] = build_ranked_dict(user_inputs)

    matches = []
    for matcher in [
        dictionary_match,
        reverse_dictionary_match,
        l33t_match,
        spatial_match,
        repeat_match,
        sequence_match,
        regex_match,
        date_match,
    ]:
        matches.extend(matcher(password, _ranked_dictionaries=_ranked_dictionaries))

    return sorted(matches, key=lambda x: (x['i'], x['j']))


# dictionary match (common passwords, english, last names, etc)
@ensure_ranked_dictionaries
def dictionary_match(password, _ranked_dictionaries=None):
    pass

@ensure_ranked_dictionaries
def reverse_dictionary_match(password,
                             _ranked_dictionaries=None):
    pass


def relevant_l33t_subtable(password, table):
    pass


def enumerate_l33t_subs(table):
    pass


def translate(string, chr_map):
    pass


@ensure_ranked_dictionaries
def l33t_match(password, _ranked_dictionaries=None,
               _l33t_table=L33T_TABLE):
    pass


# repeats (aaa, abcabcabc) and sequences (abcdef)
@ensure_ranked_dictionaries
def repeat_match(password, _ranked_dictionaries=None):
    pass


@ensure_ranked_dictionaries
def spatial_match(password, _graphs=GRAPHS, _ranked_dictionaries=None):
    pass


SHIFTED_RX = re.compile(r'[~!@#$%^&*()_+QWERTYUIOP{}|ASDFGHJKL:"ZXCVBNM<>?]')


def spatial_match_helper(password, graph, graph_name):
    pass


MAX_DELTA = 5


@ensure_ranked_dictionaries
def sequence_match(password, _ranked_dictionaries=None):
    # Identifies sequences by looking for repeated differences in unicode codepoint.
    # this allows skipping, such as 9753, and also matches some extended unicode sequences
    # such as Greek and Cyrillic alphabets.
    #
    # for example, consider the input 'abcdb975zy'
    #
    # password: a   b   c   d   b    9   7   5   z   y
    # index:    0   1   2   3   4    5   6   7   8   9
    # delta:      1   1   1  -2  -41  -2  -2  69   1
    #
    # expected result:
    # [(i, j, delta), ...] = [(0, 3, 1), (5, 7, -2), (8, 9, 1)]
    pass


@ensure_ranked_dictionaries
def regex_match(password, _regexen=REGEXEN, _ranked_dictionaries=None):
    pass


@ensure_ranked_dictionaries
def date_match(password, _ranked_dictionaries=None):
    # a "date" is recognized as:
    #   any 3-tuple that starts or ends with a 2- or 4-digit year,
    #   with 2 or 0 separator chars (1.1.91 or 1191),
    #   maybe zero-padded (01-01-91 vs 1-1-91),
    #   a month between 1 and 12,
    #   a day between 1 and 31.
    #
    # note: this isn't true date parsing in that "feb 31st" is allowed,
    # this doesn't check for leap years, etc.
    #
    # recipe:
    # start with regex to find maybe-dates, then attempt to map the integers
    # onto month-day-year to filter the maybe-dates into dates.
    # finally, remove matches that are substrings of other matches to reduce noise.
    #
    # note: instead of using a lazy or greedy regex to find many dates over the full string,
    # this uses a ^...$ regex against every substring of the password -- less performant but leads
    # to every possible date match.
    pass


def map_ints_to_dmy(ints):
    # given a 3-tuple, discard if:
    #   middle int is over 31 (for all dmy formats, years are never allowed in
    #   the middle)
    #   middle int is zero
    #   any int is over the max allowable year
    #   any int is over two digits but under the min allowable year
    #   2 ints are over 31, the max allowable day
    #   2 ints are zero
    #   all ints are over 12, the max allowable month
    pass


def map_ints_to_dm(ints):
    pass


def two_to_four_digit_year(year):
    pass
