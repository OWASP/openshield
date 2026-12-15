"""Regression tests for ai.chunker."""

import pytest

from ai.chunker import _split_text, chunk_documents


def test_split_text_rejects_overlap_gte_chunk_size():
    with pytest.raises(ValueError, match="chunk_overlap"):
        _split_text("a" * 100, chunk_size=10, chunk_overlap=10)
    with pytest.raises(ValueError, match="chunk_overlap"):
        _split_text("a" * 100, chunk_size=10, chunk_overlap=20)


def test_split_text_rejects_non_positive_chunk_size():
    with pytest.raises(ValueError, match="chunk_size"):
        _split_text("hello", chunk_size=0, chunk_overlap=0)
    with pytest.raises(ValueError, match="chunk_size"):
        _split_text("hello", chunk_size=-5, chunk_overlap=0)


def test_split_text_rejects_negative_overlap():
    with pytest.raises(ValueError, match="chunk_overlap"):
        _split_text("hello world", chunk_size=5, chunk_overlap=-1)


@pytest.mark.parametrize("blank", ["", "   ", "\n\t  \n"])
def test_split_text_drops_blank_short_chunks(blank):
    assert _split_text(blank, chunk_size=512, chunk_overlap=64) == []


def test_split_text_strips_short_non_blank_chunk():
    assert _split_text("  hello world  \n", chunk_size=512, chunk_overlap=64) == ["hello world"]


def test_chunk_documents_skips_blank_content():
    docs = [
        {"id": "doc1", "content": "   \n  ", "metadata": {"source": "test"}},
        {"id": "doc2", "content": "valid content", "metadata": {"source": "test"}},
    ]
    chunks = chunk_documents(docs, chunk_size=512, chunk_overlap=64)
    assert len(chunks) == 1
    assert chunks[0]["id"] == "doc2_chunk_0"
    assert chunks[0]["content"] == "valid content"
