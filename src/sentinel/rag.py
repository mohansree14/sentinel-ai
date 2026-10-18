"""Security knowledge base: markdown docs -> chunks -> local embeddings -> pgvector.

python -m sentinel.rag --ingest            # (re)build the collection
python -m sentinel.rag "failed logins"     # query it
"""

import argparse
from functools import lru_cache
from pathlib import Path

from fastembed import TextEmbedding
from langchain_core.documents import Document
from langchain_core.embeddings import Embeddings
from langchain_postgres import PGVector
from langchain_text_splitters import MarkdownHeaderTextSplitter

from sentinel.config import get_settings

EMBED_MODEL = "BAAI/bge-small-en-v1.5"  # 384-dim, ~130MB ONNX, runs on CPU with no API key
COLLECTION = "knowledge"


class FastEmbedEmbeddings(Embeddings):
    def __init__(self, cache_dir: Path) -> None:
        self.model = TextEmbedding(EMBED_MODEL, cache_dir=str(cache_dir))

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [[float(x) for x in v] for v in self.model.embed(texts)]

    def embed_query(self, text: str) -> list[float]:
        return [float(x) for x in next(iter(self.model.query_embed(text)))]


@lru_cache
def embeddings() -> FastEmbedEmbeddings:
    return FastEmbedEmbeddings(get_settings().embed_cache_dir)


def load_chunks(directory: Path) -> list[Document]:
    """One chunk per `##` section, prefixed with doc title and section so chunks stand alone."""
    splitter = MarkdownHeaderTextSplitter([("#", "title"), ("##", "section")])
    chunks = []
    for path in sorted(directory.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        source = next((ln[8:] for ln in text.splitlines() if ln.startswith("Source: ")), "")
        sections = [d for d in splitter.split_text(text) if "section" in d.metadata]
        for i, doc in enumerate(sections):  # the title-only preamble is just the source URL
            title = doc.metadata.get("title", path.stem)
            doc.page_content = f"{title} - {doc.metadata['section']}\n{doc.page_content}"
            doc.metadata |= {"doc": path.stem, "source": source}
            doc.id = f"{path.stem}#{i}"
            chunks.append(doc)
    return chunks


def store(*, reset: bool = False) -> PGVector:
    return PGVector(
        embeddings=embeddings(),
        connection=get_settings().database_url,
        collection_name=COLLECTION,
        pre_delete_collection=reset,
        use_jsonb=True,
    )


def ingest() -> int:
    chunks = load_chunks(get_settings().knowledge_dir)
    store(reset=True).add_documents(chunks, ids=[c.id for c in chunks])
    return len(chunks)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("query", nargs="?")
    parser.add_argument("--ingest", action="store_true")
    args = parser.parse_args()
    if args.ingest:
        print(f"ingested {ingest()} chunks into '{COLLECTION}'")
    if args.query:
        for doc, score in store().similarity_search_with_score(args.query, k=3):
            print(f"{score:.3f}  {doc.id}  {doc.page_content.splitlines()[0]}")


if __name__ == "__main__":
    main()
