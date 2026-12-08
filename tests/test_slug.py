from tests.context import collect
from src.textkit import slug


def test_slug():
    assert slug('Hello World') == 'hello-world'
