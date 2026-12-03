"""Local knowledge base for the model context (L5): ChromaDB + Ollama embeddings.

Knowledge is documentary (ATT&CK summaries, runbooks). It is never evidence:
a retrieved passage can explain or suggest, it cannot prove what happened.

Pipeline: markdown files -> chunks (one per "## " section) -> vectors from
nomic-embed-text on the model server -> ChromaDB collection on disk.

    python -m investigation.knowledge index             (re)build the index
    python -m investigation.knowledge search "renamed powershell"
"""

import argparse
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from urllib.error import URLError
from urllib.request import Request, urlopen

import chromadb
from chromadb.config import Settings

from investigation.llm import ModelError, OllamaSettings

KNOWLEDGE_DIR = Path(__file__).resolve().parent.parent / "knowledge"
INDEX_DIR = Path("kb_index")
COLLECTION = "soc_knowledge"
MAX_CHUNK_CHARS = 1500
REQUIRED_FIELDS = ("id", "title", "kind", "source")


# --- Documents and chunks ----------------------------------------------------------

@dataclass(frozen=True)
class Chunk:
    chunk_id: str
    doc_id: str
    title: str
    kind: str
    source: str
    section: str
    text: str


def parse_document(path: Path) -> tuple[dict, str]:
    """Split a markdown file into its front matter (key: value lines) and its body."""
    raw = path.read_text(encoding="utf-8")
    if not raw.startswith("---\n"):
        raise ValueError(f"{path.name}: missing front matter")
    header, body = raw[4:].split("\n---\n", 1)
    meta = dict(line.split(": ", 1) for line in header.splitlines() if line.strip())
    missing = [field for field in REQUIRED_FIELDS if field not in meta]
    if missing:
        raise ValueError(f"{path.name}: missing {', '.join(missing)}")
    return meta, body


def chunk_document(meta: dict, body: str, max_chars: int = MAX_CHUNK_CHARS) -> list[Chunk]:
    """One chunk per '## ' section, prefixed with the document title so it stands alone.
    Text before the first heading becomes an 'Overview' section."""
    sections: list[tuple[str, list[str]]] = [("Overview", [])]
    for line in body.splitlines():
        if line.startswith("## "):
            sections.append((line[3:].strip(), []))
        else:
            sections[-1][1].append(line)

    chunks = []
    for heading, lines in sections:
        text = "\n".join(lines).strip()
        if not text:
            continue
        content = f"{meta['title']} - {heading}\n{text}"
        for start in range(0, len(content), max_chars):   # an oversized section is split, never cut off
            chunks.append(Chunk(
                chunk_id=f"{meta['id']}#{len(chunks)}",
                doc_id=meta["id"], title=meta["title"], kind=meta["kind"],
                source=meta["source"], section=heading,
                text=content[start:start + max_chars],
            ))
    return chunks


def load_chunks(directory: Path = KNOWLEDGE_DIR) -> list[Chunk]:
    chunks = []
    for path in sorted(directory.glob("*.md")):
        chunks += chunk_document(*parse_document(path))
    return chunks


# --- Embeddings ----------------------------------------------------------------------

class Embedder(Protocol):
    model: str

    def embed_documents(self, texts: list[str]) -> list[list[float]]: ...
    def embed_query(self, text: str) -> list[float]: ...


class OllamaEmbedder:
    """nomic-embed-text expects a task prefix: 'search_document: ' for stored
    passages, 'search_query: ' for questions. Forgetting it degrades retrieval."""

    def __init__(self, settings: OllamaSettings | None = None, model: str | None = None, timeout: float = 60.0):
        self.settings = settings or OllamaSettings.from_env()
        self.model = model or os.environ.get("OLLAMA_EMBED_MODEL", "nomic-embed-text")
        self.timeout = timeout

    def _embed(self, inputs: list[str]) -> list[list[float]]:
        request = Request(
            f"{self.settings.url}/api/embed",
            data=json.dumps({"model": self.model, "input": inputs}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                vectors = json.loads(response.read())["embeddings"]
        except (URLError, TimeoutError, KeyError, json.JSONDecodeError) as error:
            raise ModelError(f"embedding server unavailable or invalid answer: {error}") from error
        if len(vectors) != len(inputs):
            raise ModelError("embedding server returned a different number of vectors")
        return vectors

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return self._embed([f"search_document: {text}" for text in texts])

    def embed_query(self, text: str) -> list[float]:
        return self._embed([f"search_query: {text}"])[0]


# --- Index and search ------------------------------------------------------------------

@dataclass(frozen=True)
class KnowledgeHit:
    chunk_id: str
    title: str
    kind: str
    source: str
    text: str
    distance: float        # cosine distance: 0 = same direction, higher = less related


class KnowledgeBase:
    def __init__(self, client, embedder: Embedder, collection: str = COLLECTION):
        self.embedder = embedder
        # embedding_function=None: Chroma never downloads its own default model;
        # every vector comes from our embedder, and text-only queries are refused.
        self.collection = client.get_or_create_collection(
            collection,
            embedding_function=None,
            configuration={"hnsw": {"space": "cosine"}},
            metadata={"embedding_model": embedder.model},
        )
        indexed_with = self.collection.metadata.get("embedding_model")
        if indexed_with != embedder.model:
            # Vectors from two models are not comparable: mixing them breaks search silently.
            raise ValueError(f"index built with {indexed_with}, not {embedder.model}: rebuild it")

    def count(self) -> int:
        return self.collection.count()

    def index(self, chunks: list[Chunk]) -> int:
        if not chunks:
            return 0
        self.collection.upsert(
            ids=[c.chunk_id for c in chunks],
            documents=[c.text for c in chunks],
            embeddings=self.embedder.embed_documents([c.text for c in chunks]),
            metadatas=[{"title": c.title, "kind": c.kind, "source": c.source, "section": c.section} for c in chunks],
        )
        return len(chunks)

    def search(self, query: str, k: int = 3, max_per_document: int | None = None) -> list[KnowledgeHit]:
        """Closest passages first. max_per_document caps passages from one document,
        so a single long runbook cannot fill every slot (diversity, L5.3)."""
        if self.count() == 0:
            return []                       # not indexed yet: no knowledge rather than an error
        k = max(1, min(k, self.count()))
        pool = self.count() if max_per_document else k   # the index is small: rank everything, then filter
        result = self.collection.query(
            query_embeddings=[self.embedder.embed_query(query)],
            n_results=pool,
            include=["documents", "metadatas", "distances"],
        )
        hits, per_document = [], {}
        for cid, doc, meta, dist in zip(
            result["ids"][0], result["documents"][0], result["metadatas"][0], result["distances"][0]
        ):
            doc_id = cid.split("#")[0]
            if max_per_document and per_document.get(doc_id, 0) >= max_per_document:
                continue
            per_document[doc_id] = per_document.get(doc_id, 0) + 1
            hits.append(KnowledgeHit(chunk_id=cid, title=meta["title"], kind=meta["kind"], source=meta["source"],
                                     text=doc, distance=round(dist, 3)))
            if len(hits) == k:
                break
        return hits


def open_knowledge_base(path: Path = INDEX_DIR, embedder: Embedder | None = None) -> KnowledgeBase:
    # Local only: no usage telemetry leaves the lab.
    client = chromadb.PersistentClient(path=str(path), settings=Settings(anonymized_telemetry=False))
    return KnowledgeBase(client, embedder or OllamaEmbedder())


def main() -> None:
    parser = argparse.ArgumentParser(description="Build or query the local knowledge base")
    parser.add_argument("--path", type=Path, default=INDEX_DIR, help="ChromaDB folder (kept out of Git)")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("index", help="(re)index the files in knowledge/")
    search = commands.add_parser("search", help="find the passages closest to a question")
    search.add_argument("query")
    search.add_argument("-k", type=int, default=3)
    search.add_argument("--per-doc", type=int, default=None, help="at most N passages per document")
    args = parser.parse_args()

    try:
        kb = open_knowledge_base(args.path)
        if args.command == "index":
            chunks = load_chunks()
            print(f"Indexed {kb.index(chunks)} chunks from {len({c.doc_id for c in chunks})} documents "
                  f"with {kb.embedder.model}; collection now holds {kb.count()}.")
            return
        for hit in kb.search(args.query, args.k, max_per_document=args.per_doc):
            print(f"{hit.distance:.3f}  {hit.chunk_id:<12} {hit.title}")
            print(f"       source: {hit.source}")
    except ModelError as error:
        print(f"Embedding model unavailable (is the SSH tunnel open?): {error}")


if __name__ == "__main__":
    main()
