from tests.context import collect
from src.textkit import normalize, title_case


def test_normalize():
    assert normalize('  a   b  ') == 'a b'


def test_title():
    assert title_case('hello world') == 'Hello World'
