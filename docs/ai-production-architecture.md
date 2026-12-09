# OpenShield AI: Production Architecture Diagrams

## CSPM agent and MCP today

The packaged CLI sends questions to the agent API. MCP clients use a separate server that exposes scoped CSPM tools.

```mermaid
flowchart TB
    CLI["openshield ask"] --> API["Agent API"]
    API --> SCOPE["Bind tenant and check subscription"]
    SCOPE --> LOOP["Agent loop"]
    LOOP <-->|"Tool requests and results"| MODEL["Configured model provider"]
    LOOP --> POLICY["Role-based tool checks"]
    POLICY --> TOOLS["CSPM tools"]
    CLIENT["MCP client"] --> MCP["MCP server"]
    MCP --> MCP_POLICY["Deployment tenant, subscription allowlist and role checks"]
    MCP_POLICY --> TOOLS
    TOOLS --> EVIDENCE["Azure scan data and compliance findings"]
```

See the [agent design](superpowers/specs/2026-11-06-cspm-ai-rag-agent-design.md) for implementation context.

## Proposed RAG deployment and local inference

The diagrams below describe a separate RAG API path and its proposed self-hosted model deployment. Local inference, wider agent orchestration, and the deployment tiers are design targets.

## 1. High-level component architecture

```mermaid
flowchart TB
    subgraph client["Client"]
        UI["Web UI / CLI / chat"]
    end

    subgraph api["OpenShield API (Flask)"]
        direction TB
        ROUTE["api/routes/ai.py<br/>auth · tenant scope · rate limit<br/>timeout · token budget · audit log"]
        GUARD["api/services/ai_guard.py<br/>injection fencing (LLM01)<br/>output validation (LLM05)"]
        RAG["ai/ retrieve()<br/>BM25 over bm25_index.json"]
        PROV["api/services/ai_provider.py<br/>get_completion(provider, ...)"]
        ROUTE --> GUARD --> PROV
        ROUTE --> RAG --> GUARD
    end

    subgraph data["Evidence + knowledge"]
        DB[("Postgres<br/>scans + findings")]
        IDX[["ai/vectorstore/<br/>bm25_index.json"]]
    end

    subgraph models["Model backends (pluggable)"]
        ANTH["anthropic<br/>(BYO key)"]
        GROQ["groq<br/>(free, OSS)"]
        GEM["gemini<br/>(BYO key)"]
        LOCAL["local (NEW)<br/>OpenAI-compatible base_url<br/>Ollama (CPU) / vLLM (GPU)<br/>no key, no data leaves"]
    end

    UI -->|"HTTPS question"| ROUTE
    ROUTE -->|"load findings server-side"| DB
    RAG --- IDX
    PROV --> ANTH
    PROV --> GROQ
    PROV --> GEM
    PROV --> LOCAL

    style LOCAL fill:#1f6f3f,color:#fff
    style GUARD fill:#5b3a7a,color:#fff
```

The proposed local provider is shown in green. The purple node represents the guardrail layer in the RAG request flow.

## 2. Request data flow (self-hosted tier, no data leaves)

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant R as ai.py route
    participant DB as Postgres
    participant K as BM25 RAG
    participant G as ai_guard
    participant M as local model<br/>(Ollama / vLLM)

    U->>R: POST question (authenticated)
    R->>R: verify auth + bind tenant/scope
    R->>DB: load findings from completed scan
    DB-->>R: findings (server-side, never from body)
    R->>K: retrieve grounded knowledge
    K-->>R: top chunks + sources
    R->>G: fence untrusted text in random-boundary blocks
    G-->>R: prompt with fenced evidence
    R->>M: get_completion("local", prompt)  [in-house endpoint]
    M-->>R: raw completion
    R->>G: validate output vs evidence (drop hallucinated rule IDs)
    G-->>R: clean, cited answer
    R-->>U: grounded answer + sources
    Note over R,M: No outbound third-party call.<br/>Failure surfaces as explicit error, never a zeroed "all clear".
```

## 3. Deployment tiers (one code path, operator chooses)

```mermaid
flowchart LR
    CODE["Same get_completion()<br/>+ local provider"]

    subgraph A["Tier A — Free hosted"]
        GROQ2["Groq API<br/>$0 · fast · data leaves to Groq"]
    end
    subgraph B["Tier B — Self-hosted CPU"]
        OLL["Ollama sidecar<br/>8B Q4 · 8-10GB RAM · no GPU<br/>$0 extra · 10-30s/answer · no data leaves"]
    end
    subgraph C["Tier C — Self-hosted GPU"]
        VLLM["vLLM<br/>~24GB VRAM (4090 / L4)<br/>fast · multi-user · no data leaves"]
    end

    CODE --> A
    CODE --> B
    CODE --> C

    style B fill:#1f6f3f,color:#fff
```

Recommended launch default: keep BYO cloud, add `local`, ship the self-hosted
path on **Tier B (Ollama CPU)** so the free / no-data-leaves claim is real with
existing CPU capacity where available. **Tier C** is the documented enterprise scale-up.

## 4. Tier B container topology (Ollama sidecar)

```mermaid
flowchart TB
    subgraph host["Single host / docker-compose"]
        API["openshield-api<br/>Flask + gunicorn"]
        OLLAMA["ollama<br/>:11434<br/>llama3.1:8b-q4"]
        PG[("postgres")]
        API -->|"OPENSHIELD_LOCAL_BASE_URL<br/>http://ollama:11434/v1"| OLLAMA
        API --> PG
    end
    NET(["Internet"]) -.->|"only user HTTPS,<br/>no model egress"| API

    style OLLAMA fill:#1f6f3f,color:#fff
```

## 5. Phased roadmap

```mermaid
flowchart LR
    P1["Phase 1 — launch blocker<br/>• local provider<br/>• Ollama sidecar recipe<br/>• build RAG index at startup<br/>• auth + tenant scope<br/>• timeout + token budget + audit log"]
    P2["Phase 2<br/>• SSE streaming chat<br/>• embedding RAG (optional)<br/>• vLLM GPU recipe"]
    P3["Phase 3<br/>• fine-tuned CSPM 7B<br/>drops into local provider<br/>(model-name swap)"]
    P1 --> P2 --> P3

    style P1 fill:#7a3a3a,color:#fff
```

## 6. Trust boundary summary

```mermaid
flowchart TB
    subgraph trusted["Trusted deployment boundary"]
        direction TB
        API2["API + guardrails"]
        DB2[("findings")]
        M2["local model"]
    end
    subgraph external["External (only when BYO cloud is used)"]
        CLOUD["Anthropic / Groq / Gemini"]
    end

    API2 --- DB2
    API2 --- M2
    API2 -.->|"ONLY if operator picks a cloud provider"| CLOUD

    style M2 fill:#1f6f3f,color:#fff
    style CLOUD fill:#8a5a1a,color:#fff
```

On the self-hosted tiers, the dashed line to external cloud never activates:
findings, prompts, and answers all stay inside the trusted boundary.
