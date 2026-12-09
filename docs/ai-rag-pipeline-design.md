# OpenShield AI: RAG Pipeline Design

**Date:** 2026-12-05
**Scope:** the retrieval-augmented-generation pipeline that grounds the AI
endpoints. Describes what ships today on `feat/pip-release` and the production
target. Companion to the
[production model design spec](superpowers/specs/2026-12-05-openshield-ai-production-model-design.md).

## 1. What the RAG is for

Ground every AI answer in OpenShield's own knowledge (scanner rules, compliance
controls, investigation playbooks) so the model explains and cites real
OpenShield material instead of inventing it. The retrieved text is injected as a
fenced, untrusted KNOWLEDGE block in the prompt; the model is told to answer from
it and cite rule IDs or controls.

## 2. Pipeline stages (as implemented)

```mermaid
flowchart TB
    subgraph ingest["1. Ingestion — ai/loader.py"]
        R["scanner/rules/az_*.py<br/>parse RULE_ID, NAME, SEVERITY,<br/>CATEGORY, DESCRIPTION, REMEDIATION<br/>source=openShield_rule"]
        C["compliance/frameworks/*.json<br/>CIS, NIST CSF, ISO 27001, SOC2<br/>one doc per control<br/>source=compliance_framework"]
        S["ai/knowledge/skills/**/*.md<br/>+ rule_mapping.json<br/>dynamic grounding: inject matching<br/>rule IDs by category keyword<br/>source=claude_red_skill"]
    end
    subgraph chunk["2. Chunking — ai/chunker.py"]
        CH["split 512 chars, overlap 64<br/>newline-aware boundary<br/>carry parent_doc_id,<br/>chunk_index, total_chunks"]
    end
    subgraph index["3. Index build — ai/embed.py (offline)"]
        IX["tokenize (lowercase, drop stopwords<br/>+ tokens len<=2)<br/>term freq per chunk, doc freq<br/>idf = log((N-df+0.5)/(df+0.5)+1)<br/>avg_dl<br/>write bm25_index.json (atomic tmp+replace)"]
    end
    subgraph retrieve["4. Retrieval — ai/retriever.py"]
        RT["load + validate index<br/>tokenize query<br/>BM25 score (k1=1.5, b=0.75)<br/>top 5 chunks<br/>map to text + source + source_meta"]
    end

    R --> CH
    C --> CH
    S --> CH
    CH --> IX
    IX -->|bm25_index.json| RT

    style IX fill:#7a3a3a,color:#fff
```

- **Ingestion** (`ai/loader.py`): three sources become uniform `{id, content, metadata}` documents. Rules are parsed from the Python rule modules by field name. Compliance controls are read from the framework JSON files. Skill markdown gets "dynamic grounding": for each skill, category keywords from `rule_mapping.json` are matched (word-boundary aware) and the relevant scanner rule IDs are appended, so a playbook points at the rules that implement it.
- **Chunking** (`ai/chunker.py`): 512-character chunks with 64 overlap, split on the nearest newline so a chunk does not cut mid-line. Each chunk keeps its parent document metadata plus its index.
- **Index build** (`ai/embed.py`): a pure-Python BM25 index. No embeddings, no external service. It computes term frequencies, document frequencies, IDF, and average document length, then writes `ai/vectorstore/bm25_index.json` atomically. Run by `python -m ai.embed`.
- **Retrieval** (`ai/retriever.py`): loads and strictly validates the index, tokenizes the query the same way, scores every chunk with BM25 (`k1=1.5`, `b=0.75`), returns the top 5 with normalized `source` and `source_meta` for the frontend citation badges. A missing or malformed index raises `VectorStoreNotBuilt` (the route turns this into a 503, never a silent empty answer).

## 3. Query path at request time (ai/routes/ai.py)

```mermaid
sequenceDiagram
    autonumber
    participant EP as AI endpoint
    participant Q as query builder
    participant RT as retriever.retrieve()
    participant G as ai_guard
    participant M as model
    EP->>Q: build retrieval query
    Note over Q: findings endpoints use rule_id + rule_name ONLY<br/>(untrusted description/resource excluded from steering)<br/>ai_ask uses the operator question text
    Q->>RT: query, n_results=5
    RT-->>Q: chunks + sources
    Q->>G: wrap context in KNOWLEDGE data block (random boundary)
    G-->>EP: injection-safe prompt
    EP->>M: prompt (findings block + knowledge block)
    M-->>EP: answer
    EP-->>EP: validate output vs evidence, attach sources
```

The key safety choice: for finding-driven endpoints the retrieval query is built
from rule identity only (`_retrieval_query`), so an attacker-controlled
description or resource name cannot steer *which* knowledge is retrieved. The
free-text `ai_ask` endpoint queries with the operator's own question.

## 4. Production target

```mermaid
flowchart LR
    subgraph now["Launch (keep)"]
        BM["BM25 index<br/>built at startup/deploy<br/>(no more manual 503s)"]
    end
    subgraph p2["Phase 2 (optional)"]
        HY["Hybrid retrieval<br/>BM25 + local embeddings<br/>(nomic-embed-text, CPU)<br/>over finding narratives + playbooks"]
    end
    subgraph always["Invariant"]
        EX["Exact structured backstop:<br/>counts, lists, compliance verdicts<br/>come from SQL, never similarity"]
    end
    BM --> HY
    BM --- EX
    HY --- EX
    style BM fill:#1f6f3f,color:#fff
    style EX fill:#5b3a7a,color:#fff
```

- **Launch blocker (the one real gap):** build the BM25 index automatically at container build or app startup when missing, so retrieval never 503s in production. No change to `retrieve()` or the index format.
- **Phase 2 (optional):** add a local embedding retriever (`nomic-embed-text` via Ollama, CPU-fine) for semantic recall over finding narratives and playbooks, keeping BM25 as a backstop. Runs entirely in-house, so it does not break the no-data-leaves promise.
- **Invariant regardless of retriever:** any quantitative claim (counts, lists, compliance pass/fail) is served from exact structured data, never vector similarity, so the tool never undercounts criticals.

## 5. Why BM25 is the right default (not a limitation)

- The corpus is bounded and keyword-rich (rule IDs, control IDs, Azure resource types), where exact term matching is strong.
- Zero infra, zero model calls, deterministic, trivially auditable.
- No embedding model means no extra egress and nothing to host for retrieval at launch.
- The ceiling is semantic recall on free-text narratives, which is exactly what the phase-2 hybrid adds when it is needed.

## 6. Testing

- Index build is reproducible and the index passes its own validator.
- Retrieval returns real sources for a known query; citations point at real rules/controls.
- A missing or malformed index raises `VectorStoreNotBuilt` and the route returns 503, never an empty "all clear".
- The finding-driven retrieval query contains no untrusted description/resource text (guards against injection steering retrieval).
