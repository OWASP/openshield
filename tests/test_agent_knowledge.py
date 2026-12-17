"""Knowledge base content and retrieval quality for the agent's search_knowledge tool."""

from __future__ import annotations

import pytest

from ai import embed, loader, retriever
from api.agent import tools

REMOVED_WEB_SKILLS = {"offensive-sqli", "offensive-waf-bypass", "offensive-idor", "offensive-ssrf"}
NEW_DEFENSIVE_SKILLS = {
    "azure-attack-techniques-mitre",
    "azure-attack-path-analysis",
    "cspm-remediation-prioritization",
}


@pytest.fixture(scope="module")
def index_path(tmp_path_factory):
    """Build a real BM25 index into a temp dir so tests never depend on the gitignored one."""
    directory = tmp_path_factory.mktemp("vectorstore")
    path = directory / "bm25_index.json"
    mp = pytest.MonkeyPatch()
    mp.setattr(embed, "VECTORSTORE_DIR", directory)
    mp.setattr(embed, "INDEX_PATH", path)
    mp.setattr(retriever, "INDEX_PATH", path)
    embed.build_vectorstore()
    yield path
    mp.undo()


@pytest.fixture
def built_index(index_path, monkeypatch):
    monkeypatch.setattr(retriever, "INDEX_PATH", index_path)


def _skill_names():
    return {d["metadata"]["skill_name"] for d in loader.load_skill_documents()}


def test_web_app_offensive_skills_are_not_in_the_knowledge_base():
    assert not (_skill_names() & REMOVED_WEB_SKILLS)


def test_defensive_azure_skills_are_loaded():
    assert NEW_DEFENSIVE_SKILLS <= _skill_names()


@pytest.mark.parametrize(
    "query,expected_sources",
    [
        ("how does lateral movement work from a public storage account", {"azure-attack-path-analysis"}),
        ("what should I patch first", {"cspm-remediation-prioritization"}),
        ("how do attackers use the instance metadata service", {"azure-attack-techniques-mitre"}),
        ("how do I break an attack path at the cheapest point", {"azure-attack-path-analysis"}),
    ],
)
def test_conceptual_questions_retrieve_the_relevant_guidance(built_index, query, expected_sources):
    sources = {c["source"] for c in retriever.retrieve(query, n_results=3)}
    assert sources & expected_sources, f"{query!r} returned {sources}"


def test_rule_lookup_still_finds_the_rule(built_index):
    sources = [c["source"] for c in retriever.retrieve("storage account public blob access", n_results=3)]
    assert "AZ-STOR-001" in sources


def test_search_knowledge_tool_end_to_end(built_index):
    out = tools.search_knowledge("how does lateral movement work from a public storage account")
    assert out and all(set(item) == {"source", "type", "text"} for item in out)
    assert any(item["source"] == "azure-attack-path-analysis" for item in out)
    assert all(len(item["text"]) <= 700 for item in out)


def test_defensive_skills_always_pair_a_weakness_with_a_fix():
    docs = {d["metadata"]["skill_name"]: d["content"].lower() for d in loader.load_skill_documents()}
    for name in NEW_DEFENSIVE_SKILLS:
        assert "fix" in docs[name] or "remediat" in docs[name]
        assert "payload" not in docs[name] and "shellcode" not in docs[name]
