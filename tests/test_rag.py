from pathlib import Path

from sentinel.rag import load_chunks

KNOWLEDGE = Path(__file__).parents[1] / "knowledge"


def test_chunks_are_self_contained_with_citations() -> None:
    chunks = load_chunks(KNOWLEDGE)
    assert len(chunks) >= 20
    assert len({c.id for c in chunks}) == len(chunks)  # stable, unique ids for upserts
    for c in chunks:
        assert c.metadata["source"], c.id
        assert c.page_content.splitlines()[0].startswith(c.metadata["title"])
