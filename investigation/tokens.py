"""Token counting with the model's real tokenizer (L3.2).

The tokenizer file is downloaded once from the official model repository and
kept out of Git (see README). Qwen3 models served by Ollama use the same
vocabulary, so counts match what the model reads, before the chat template
adds its own special tokens.
"""

from collections.abc import Callable
from pathlib import Path

from tokenizers import Tokenizer

DEFAULT_TOKENIZER = Path("models") / "qwen3-8b-tokenizer.json"


def load_token_counter(path: Path = DEFAULT_TOKENIZER) -> Callable[[str], int]:
    """Return a function text -> number of tokens for the tokenizer stored at `path`."""
    if not Path(path).is_file():
        raise FileNotFoundError(
            f"Tokenizer not found at {path}. Download it first (see README, section TOON context)."
        )
    tokenizer = Tokenizer.from_file(str(path))

    def count(text: str) -> int:
        return len(tokenizer.encode(text, add_special_tokens=False).ids)

    return count
