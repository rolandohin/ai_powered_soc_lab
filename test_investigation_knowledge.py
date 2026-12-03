"""Knowledge base tests: real ChromaDB in memory, fake embedder, no Ollama."""

import hashlib
import io
import json
import math
import re
from pathlib import Path
from urllib.error import URLError

import chromadb
import pytest

from investigation import knowledge
from investigation.knowledge import (
    KNOWLEDGE_DIR,
    KnowledgeBase,
    OllamaEmbedder,
    chunk_document,
    load_chunks,
    parse_document,
)
from investigation.llm import ModelError, OllamaSettings


class FakeEmbedder:
    """Bag of words hashed into 256 dimensions: similar words give close vectors."""

    def __init__(self, model="fake-embed"):
        self.model = model
        self.calls = 0

    def _vector(self, text):
        vector = [0.0] * 256
        for word in re.findall(r"[a-z0-9]+", text.lower()):
            vector[int(hashlib.md5(word.encode()).hexdigest(), 16) % 256] += 1.0
        norm = math.sqrt(sum(v * v for v in vector)) or 1.0
        return [v / norm for v in vector]

    def embed_documents(self, texts):
        self.calls += 1
        return [self._vector(t) for t in texts]

    def embed_query(self, text):
        self.calls += 1
        return self._vector(text)


@pytest.fixture
def kb():
    base = KnowledgeBase(chromadb.EphemeralClient(), FakeEmbedder(), collection=f"kb_{id(object())}")
    base.index(load_chunks())
    return base


# --- The knowledge files -----------------------------------------------------------

@pytest.mark.parametrize("path", sorted(KNOWLEDGE_DIR.glob("*.md")), ids=lambda p: p.name)
def test_every_knowledge_file_declares_its_source(path):
    meta, _ = parse_document(path)
    assert meta["kind"] in {"attack_technique", "runbook"}
    assert meta["source"]


def test_file_without_front_matter_is_refused(tmp_path):
    bad = tmp_path / "bad.md"
    bad.write_text("## Section\ntext", encoding="utf-8")
    with pytest.raises(ValueError, match="missing front matter"):
        parse_document(bad)


# --- Chunking --------------------------------------------------------------------------

META = {"id": "DOC", "title": "Title", "kind": "runbook", "source": "s"}


def test_one_chunk_per_section_with_title_and_overview():
    chunks = chunk_document(META, "intro text\n## First\none\n## Second\ntwo")
    assert [c.section for c in chunks] == ["Overview", "First", "Second"]
    assert chunks[1].text == "Title - First\none"
    assert [c.chunk_id for c in chunks] == ["DOC#0", "DOC#1", "DOC#2"]


def test_long_section_is_split_without_losing_text():
    body = "## Long\n" + "x" * 3500
    chunks = chunk_document(META, body, max_chars=1500)
    assert len(chunks) == 3
    assert "".join(c.text for c in chunks).count("x") == 3500


# --- Index and search ---------------------------------------------------------------------

def test_all_chunks_are_indexed(kb):
    assert kb.count() == len(load_chunks())


def test_reindexing_does_not_duplicate(kb):
    kb.index(load_chunks())
    assert kb.count() == len(load_chunks())


def test_search_finds_the_relevant_technique_with_its_source(kb):
    hits = kb.search("renamed copy of powershell detected through OriginalFileName", k=2)
    assert hits[0].chunk_id.startswith("T1036.003")
    assert hits[0].source == "https://attack.mitre.org/techniques/T1036/003/"
    assert hits[0].distance <= hits[1].distance


def test_search_finds_the_runbook(kb):
    hits = kb.search("memory acquisition requires analyst approval", k=1)
    assert hits[0].chunk_id.startswith("RB-PS-001")


def test_k_is_bounded_by_the_collection_size(kb):
    assert len(kb.search("powershell", k=1000)) == kb.count()


def test_index_built_with_another_model_is_refused():
    client = chromadb.EphemeralClient()
    KnowledgeBase(client, FakeEmbedder("model-a"), collection="kb_mismatch")
    with pytest.raises(ValueError, match="rebuild"):
        KnowledgeBase(client, FakeEmbedder("model-b"), collection="kb_mismatch")


def test_chroma_never_embeds_text_by_itself(kb):
    # No default embedding model: a text-only query must fail instead of downloading one.
    with pytest.raises(ValueError):
        kb.collection.query(query_texts=["powershell"], n_results=1)


# --- Ollama embedder -------------------------------------------------------------------------

class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_ollama_embedder_adds_task_prefixes(monkeypatch):
    sent = []

    def fake_urlopen(request, timeout):
        body = json.loads(request.data)
        sent.append((request.full_url, body))
        return FakeResponse(json.dumps({"embeddings": [[0.1, 0.2]] * len(body["input"])}).encode())

    monkeypatch.setattr(knowledge, "urlopen", fake_urlopen)
    embedder = OllamaEmbedder(OllamaSettings(url="http://127.0.0.1:11435"), model="nomic-embed-text")
    embedder.embed_documents(["passage"])
    embedder.embed_query("question")
    assert sent[0][0] == "http://127.0.0.1:11435/api/embed"
    assert sent[0][1] == {"model": "nomic-embed-text", "input": ["search_document: passage"]}
    assert sent[1][1]["input"] == ["search_query: question"]


def test_ollama_embedder_failure_is_a_model_error(monkeypatch):
    def fake_urlopen(request, timeout):
        raise URLError("connection refused")

    monkeypatch.setattr(knowledge, "urlopen", fake_urlopen)
    with pytest.raises(ModelError, match="embedding server"):
        OllamaEmbedder(OllamaSettings()).embed_query("x")


def test_wrong_number_of_vectors_is_rejected(monkeypatch):
    monkeypatch.setattr(knowledge, "urlopen",
                        lambda request, timeout: FakeResponse(json.dumps({"embeddings": []}).encode()))
    with pytest.raises(ModelError, match="different number"):
        OllamaEmbedder(OllamaSettings()).embed_documents(["a", "b"])


def test_empty_index_returns_no_passage():
    empty = KnowledgeBase(chromadb.EphemeralClient(), FakeEmbedder(), collection="kb_empty")
    assert empty.search("powershell") == []


def test_per_document_cap_brings_other_documents(kb):
    query = "runbook get_parent_process get_script_blocks analyst approval memory acquisition escalate"
    unbounded = kb.search(query, k=3)
    diverse = kb.search(query, k=3, max_per_document=1)
    documents = [h.chunk_id.split("#")[0] for h in diverse]
    assert len(documents) == len(set(documents)) == 3                        # never twice the same document
    assert len(set(documents)) >= len({h.chunk_id.split("#")[0] for h in unbounded})
    assert diverse[0].chunk_id == unbounded[0].chunk_id                      # the best passage is kept
