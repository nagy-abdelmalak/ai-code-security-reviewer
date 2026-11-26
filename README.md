# AICSR — AI Code Security Reviewer

[![CI](https://github.com/nagy-abdelmalak/ai-code-security-reviewer/actions/workflows/ci.yml/badge.svg)](https://github.com/nagy-abdelmalak/ai-code-security-reviewer/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-backend-009688)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-pgvector-336791)

AICSR finds security vulnerabilities in Python code by running static analysis
(Semgrep, Bandit) and large language models side by side — then links every
finding to its official [MITRE CWE](https://cwe.mitre.org) entry using
retrieval-augmented generation (RAG).

It started as my thesis project at Sapienza University of Rome, comparing SAST
tools with LLMs, and I keep extending it into a production-grade AI system.

<!-- TODO: add a screenshot of the results page: docs/screenshots/results.png -->

---

## Why

- **SAST tools** are fast and deterministic, but they miss whole classes of
  issues and give no explanation of _why_ code is vulnerable.
- **LLMs** catch more and explain well, but they are slower, their output varies
  between runs, and their explanations come from memory, with no source.

AICSR runs both, measures each one, and grounds the results in an authoritative
source.

## Features

- **Concurrent analysis** — Semgrep, Bandit and any selected LLMs run in parallel
  on the same submission.
- **Multi-provider LLMs** — Groq, OpenRouter and Google via LangChain, with
  versioned prompts and robust parsing of model output.
- **CWE citations (RAG)** — each finding's message is searched against a CWE
  knowledge base in PostgreSQL/pgvector; matches above a calibrated score are
  attached as citations.
- **Auditor workflow** — role-based access (developer / auditor / admin);
  auditors classify findings as confirmed or false positive.
- **Measured, not assumed** — a SAST-vs-LLM benchmark and a retrieval evaluation
  on a frozen test set (results below).
- **Web UI + REST API**, JWT authentication, JSON export, audit logging.

## How it works

```mermaid
flowchart LR
    D[Developer] -->|submits code| API[FastAPI]
    API --> O[Analysis orchestrator]
    O --> S1[Semgrep]
    O --> S2[Bandit]
    O --> L[LLMs via LangChain]
    S1 & S2 & L --> F[(Findings · PostgreSQL)]
    F --> G[Grounding service]
    G -->|finding message| K[(CWE knowledge base · pgvector)]
    K -->|citations| G
    G --> R[Findings + CWE citations]
    A[Auditor] -->|confirm / false positive| F
```

Key design decisions (full write-ups in [`docs/adr`](docs/adr)):

- **Ports & Adapters** — every analyzer implements the same interface, so adding
  a model or tool doesn't touch the rest of the app
  ([ADR-002](docs/adr/002-architectural-style.md),
  [ADR-003](docs/adr/003-analyzer-port-design.md)).
- **Grounding after analysis, not before** — a finding's message is a far better
  search query than raw code, and it works for SAST findings as well as LLM ones.
  RAG attaches the right reference; it does **not** verify a finding — that stays
  with the auditor.
- **pgvector in the existing PostgreSQL** — no separate vector database to run.
- **Sandboxed analysis** of untrusted code
  ([ADR-007](docs/adr/007-sandboxing.md)); auth & RBAC in
  [ADR-006](docs/adr/006-auth-rbac-passwords.md).

## Results

### SAST vs LLM benchmark

11 deliberately vulnerable samples (SQL injection, command injection, SSRF,
insecure deserialization, …) plus 1 clean file. Run on 2026-10-22.

| Analyzer                                | Vulnerable samples flagged | Findings on clean code | Avg. time |
| --------------------------------------- | -------------------------- | ---------------------- | --------- |
| Semgrep (`auto` rules)                  | 7 / 11                     | 0                      | 3.3 s     |
| Bandit (severity ≥ medium)              | 5 / 11                     | 0                      | 0.1 s     |
| Qwen3.8-27B (Groq)                      | 11 / 11                    | 0                      | 0.6 s     |
| gpt-oss-120b (Groq)                     | 11 / 11                    | 2                      | 1.4 s     |
| north-mini-code (OpenRouter, free tier) | 11 / 11                    | 0                      | 26.4 s    |

Both SAST tools missed hardcoded secrets, path traversal, weak randomness and
SSRF with this configuration (Bandit's hardcoded-password checks are
low-severity, so the medium filter excludes them).

**Read with care:** 12 samples is a small benchmark; "flagged" means the tool
raised a finding on the sample, not that it named the exact vulnerability; LLM
results vary between runs. Reproduce with `scripts/benchmark_analyzers.py`.

### Retrieval (RAG) evaluation

89 frozen queries built from real analyzer findings, against a knowledge base of
12 CWEs, with the citation cut-off at 0.35.

|                                              | Result              |
| -------------------------------------------- | ------------------- |
| Right CWE ranked first                       | **81 / 82 (98.8%)** |
| Wrong CWE ranked first                       | 0 / 82              |
| No citation                                  | 1 / 82              |
| Out-of-scope findings correctly left uncited | 4 / 7               |

The cut-off was chosen from the data: 0.35 was the highest value that lost no
correct answers. The knowledge base is small, so treat the headline number as an
easy benchmark. Reproduce with `scripts/benchmark_retrieval.py`.

## Quick start (Docker)

```bash
git clone https://github.com/nagy-abdelmalak/ai-code-security-reviewer.git
cd ai-code-security-reviewer
cp .env.example .env      # set JWT_SECRET_KEY; add an LLM API key to enable LLM analysis
docker compose up --build
```

Load the CWE knowledge base (once, and again whenever `data/knowledge` changes —
it's safe to re-run):

```bash
docker compose run --rm app python -m scripts.ingest_knowledge
```

Then open:

- **Web UI:** http://localhost:8000/web/ — register a developer account and submit code
- **API docs:** http://localhost:8000/docs

The first build takes a few minutes: the local embedding model pulls in PyTorch.

## Local development

```bash
docker compose up -d db          # PostgreSQL + pgvector
uv sync
# in .env: DATABASE_URL=postgresql://postgres:postgres@localhost:5432/aicsr
uv run uvicorn app.main:app --reload
```

```bash
uv run pytest                    # tests
uv run ruff check app tests      # lint
```

## Configuration

| Variable                                                  | Purpose                                                                               |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| `DATABASE_URL`                                            | PostgreSQL connection string                                                          |
| `JWT_SECRET_KEY`                                          | Signing key for access tokens — use a long random value                               |
| `INITIAL_ADMIN_EMAIL`, `INITIAL_ADMIN_PASSWORD`           | Admin created on first start                                                          |
| `ENABLED_SAST_ANALYZERS`                                  | e.g. `semgrep,bandit`                                                                 |
| `SEMGREP_RULESET`, `BANDIT_SEVERITY`, `BANDIT_CONFIDENCE` | SAST tuning                                                                           |
| `LLM_PROMPT_VERSION`                                      | Prompt file in `app/analyzers/prompts/` (e.g. `v1`)                                   |
| `GROQ_API_KEY`, `OPENROUTER_API_KEY`, `GOOGLE_API_KEY`    | LLM providers (all optional)                                                          |
| `RAG_ENABLED`                                             | Turn CWE citations on/off                                                             |
| `RAG_MIN_SCORE`                                           | Citation cut-off (default `0.35`, calibrated for the default model)                   |
| `EMBEDDING_MODEL`                                         | Embedding model — changing it requires re-ingesting and recalibrating `RAG_MIN_SCORE` |

## Scripts

| Script                           | What it does                                                   |
| -------------------------------- | -------------------------------------------------------------- |
| `scripts/ingest_knowledge.py`    | Chunks, embeds and stores `data/knowledge/*.json` (idempotent) |
| `scripts/benchmark_analyzers.py` | SAST vs LLM benchmark → `reports/benchmark_<timestamp>.json`   |
| `scripts/benchmark_retrieval.py` | RAG evaluation on `data/eval/retrieval_queries.json`           |
| `scripts/debug_analyzers.py`     | Inspect raw analyzer output                                    |

## API

| Endpoint                                                    | Description                          |
| ----------------------------------------------------------- | ------------------------------------ |
| `POST /auth/register`, `POST /auth/login`, `GET /auth/me`   | Authentication                       |
| `POST /submissions/`                                        | Submit code for analysis (developer) |
| `GET /submissions/`, `GET /submissions/{id}`                | History and details                  |
| `POST /findings/{id}/reviews`, `GET /findings/{id}/reviews` | Auditor reviews                      |
| `GET /export/{submission_id}/json`                          | JSON export                          |

## Project structure

```
app/
├── analyzers/   Semgrep, Bandit, LLM adapters + versioned prompts
├── rag/         chunker, embedder, pgvector store
├── services/    analysis orchestration, grounding, reviews, auth
├── api/         routes and dependencies
└── models/      SQLModel tables
data/
├── knowledge/   CWE knowledge base (ingested)
└── eval/        frozen retrieval test set (never ingested)
docs/            ADRs, vision, NFRs, user stories, domain model
scripts/         ingestion, benchmarks, debugging
tests/
```

## Limitations

- Python code only.
- The CWE knowledge base covers 12 weaknesses; findings outside it get no
  citation or, sometimes, a near miss.
- The benchmark is small and measures detection per sample, not per vulnerability.
- RAG grounds explanations; it does not decide whether a finding is real.

## Roadmap

- [x] SAST + LLM analysis and benchmark (thesis)
- [x] CWE citations with RAG, plus retrieval evaluation
- [ ] Deployment on Azure (Container Apps, Azure PostgreSQL, Azure OpenAI)
- [ ] On-demand grounded explanations ("Explain with sources")
- [ ] Triage agent that prioritises findings
- [ ] Observability and LLM-as-judge evaluation
- [ ] Prompt-injection hardening (OWASP Top 10 for LLM applications)

## Author

**Nagy Abdelmalak** — [LinkedIn](https://www.linkedin.com/in/nagy-abdelmalak/) ·
[GitHub](https://github.com/nagy-abdelmalak)
