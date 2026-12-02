"""Token counting is tested with a tiny tokenizer built here, so CI needs no download."""

import pytest
from tokenizers import Tokenizer
from tokenizers.models import WordLevel
from tokenizers.pre_tokenizers import Whitespace

from investigation.context import compare_formats
from investigation.tokens import load_token_counter


@pytest.fixture
def tiny_tokenizer(tmp_path):
    vocab = {"[UNK]": 0, "hello": 1, "world": 2}
    tokenizer = Tokenizer(WordLevel(vocab, unk_token="[UNK]"))
    tokenizer.pre_tokenizer = Whitespace()
    path = tmp_path / "tiny-tokenizer.json"
    tokenizer.save(str(path))
    return path


def test_counter_counts_tokens_not_characters(tiny_tokenizer):
    count = load_token_counter(tiny_tokenizer)
    assert count("hello world") == 2
    assert count("hello, world") == 3          # the comma is its own token


def test_missing_tokenizer_file_gives_a_clear_error(tmp_path):
    with pytest.raises(FileNotFoundError, match="Download it first"):
        load_token_counter(tmp_path / "absent.json")


def test_counter_plugs_into_compare_formats(tiny_tokenizer):
    sizes = compare_formats({"evidence": [{"id": "hello"}]}, count=load_token_counter(tiny_tokenizer))
    assert set(sizes) == {"pretty_json", "compact_json", "toon"}
    assert all(isinstance(value, int) and value > 0 for value in sizes.values())
