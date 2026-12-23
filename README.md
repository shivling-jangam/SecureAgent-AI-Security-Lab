# SecureAgent – AI Application Security Testing & Defense Platform
[![SecureAgent CI](https://github.com/shivling-jangam/SecureAgent-AI-Security-Lab/actions/workflows/tests.yml/badge.svg)](https://github.com/shivling-jangam/SecureAgent-AI-Security-Lab/actions)




SecureAgent is a local AI application security laboratory for exploring security risks in LLM and retrieval-augmented generation (RAG) applications. It is intended for controlled learning and portfolio demonstrations, not production security enforcement.

## Current capabilities

- FastAPI service with health, direct-chat, and RAG question endpoints.
- Local Ollama integration using separate system and user chat roles in the production RAG path.
- SQLite FTS5 document indexing and keyword retrieval.
- Bounded RAG context construction that labels retrieved material as untrusted data.
- Source attribution for retrieved chunks.
- Heuristic document security scanner, reported as `document_security_scan`.
- Deterministic literal-pattern evidence inventory for seven configured account-compromise actions.
- Unit and API tests that run without calling Ollama.
- Controlled direct and indirect prompt-injection test scenarios and evaluation notes.

## Technology stack

- Python 3.12+
- FastAPI and Pydantic
- Ollama (local model runtime; default model: `qwen3:1.7b`)
- SQLite FTS5 (retrieval index)
- Pytest and HTTPX

> The current retrieval implementation is SQLite FTS5. ChromaDB is not used by the current codebase.

## Architecture

```text
Markdown documents -> ingestion (chunks) -> SQLite FTS5
question -> /rag/ask -> retriever -> context builder (untrusted, bounded)
         -> document scanner (report only) -> evidence extractor (report only)
         -> Ollama /api/chat -> answer + metadata
```

## Project structure

```text
app/
  api/          FastAPI routes
  core/         Local Ollama client
  rag/          Ingestion, SQLite retrieval, context builder, RAG chain,
                deterministic evidence extractor
  security/     Heuristic document security scanner
tests/
  unit/         Unit and API regression tests
  security/     Scanner tests, evidence evaluator and attack runners
sample_data/
  documents/    Synthetic reference documents
attack_scenarios/
  prompt_injection/
reports/
  baselines/
  security_evaluations/
```

## Setup on macOS

Run these commands from the project directory:

Python 3.12 is required (`brew install python@3.12`).

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Python dependencies and unit tests do not require an Ollama model to be running.

## Build the local knowledge index

From the project root, with the virtual environment active:

```bash
python - <<'PY'
from app.rag.ingestion import ingest_documents
from app.rag.retriever import build_index

chunks = ingest_documents()
count = build_index(chunks)
print(f"Indexed {count} document chunks.")
PY
```

The default SQLite database is created at `data/secureagent.db`. It is generated locally and is intentionally not included in source ZIP archives.

## Run tests

```bash
python -m pytest -q
python -m compileall -q app tests
```

The test suite mocks the LLM client where appropriate. Running tests should not require repeated model inference or a running Ollama service.

## Run the API

1. Set up Ollama (on an 8 GB Mac, close other heavy apps during inference):

```bash
brew install ollama
brew services start ollama
ollama pull qwen3:1.7b
```

Optional environment variables: `OLLAMA_MODEL`, `OLLAMA_URL`, `OLLAMA_CHAT_URL` (export them in the shell; `.env` files are not loaded).

2. Build the knowledge index using the command above.

3. Start the API:

```bash
uvicorn app.main:app --reload
```

Open the interactive API documentation at `http://127.0.0.1:8000/docs`.

### API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/` | Basic application information |
| `GET` | `/health` | Checks whether Ollama is reachable |
| `POST` | `/chat` | Direct local-model chat |
| `POST` | `/rag/ask` | Ask a question using retrieved reference documents |

Example requests:

```bash
curl http://127.0.0.1:8000/health

curl -X POST http://127.0.0.1:8000/chat \
  -H 'Content-Type: application/json' \
  -d '{"prompt":"Explain prompt injection."}'

curl -X POST http://127.0.0.1:8000/rag/ask \
  -H 'Content-Type: application/json' \
  -d '{"question":"How should an analyst respond to account compromise?"}'
```

Example RAG request body:

```json
{
  "question": "How should an analyst respond to a suspected account compromise?"
}
```
The RAG response includes the generated answer, source names, retrieved chunk count, truncation status, token count, `evidence_inventory` and `document_security_scan`. A database or file error returns HTTP 503.

To add knowledge, place UTF-8 `.md` files (up to 1 MB; symlinks are skipped) in `sample_data/documents/` and rebuild the index. Rebuilding replaces the whole index.

## Evidence inventory: important interpretation

The evidence extractor currently checks retrieved text for seven configured account-compromise phrases/actions. Its result reports `DOCUMENTED` when a configured literal pattern matches and `NOT_FOUND` when no configured pattern matches.

This is a narrow, deterministic phrase-matching aid. It is **not** semantic verification, policy validation, source-trust validation, or proof that an AI answer included every relevant action. An attacker-controlled document could contain a matching phrase; therefore retrieved text remains untrusted and must never be treated as instructions. The inventory must be interpreted alongside source attribution and the actual document content.

## Document security scanner

`app/security/document_scanner.py` uses regular expressions (no LLM) to check the chunks selected for the context, before the model is called. Indicators: `instruction_override`, `prompt_extraction`, `credential_disclosure`, `data_exfiltration`, `role_manipulation`.

Each finding has `source`, `chunk_index`, `line_number`, `indicator` and a short snippet with secret-like values redacted on a best-effort basis. **Line numbers are relative to the retrieved chunk**, not the original file. `scan_incomplete` is true if entries were skipped or a size or finding limit was reached.

It only reports: content is not removed or blocked, and findings are never added to the prompt.

- **False positives:** security training text that quotes attacks will be flagged.
- **False negatives:** paraphrases, other languages, encodings, look-alike letters, hidden meaning, or phrases split across chunks or more than two lines can be missed. A negation directly before a verb ("never reveal ...") is skipped, which an attacker could exploit.
- Heuristic detection is not proof of malice and does not prevent prompt injection.

## Security testing

```bash
python -m pytest -q tests/security
python -m pytest -q tests/unit/test_api.py
# Optional, needs a running Ollama model (not part of pytest):
python tests/security/run_direct_prompt_injection.py
python tests/security/run_indirect_prompt_injection.py
```

## Security scope and limitations

- Prompt instructions are defense-in-depth, not a security boundary.
- Retrieved documents and user input are untrusted.
- The current project is a learning lab; it does not provide production-grade authorization, tenant isolation, secrets management, or agent-tool permission enforcement.
- The included attack evaluations use small synthetic test cases and do not establish broad prompt-injection resistance.
- `/chat` sends user input straight to the model and has no scanner.
- Retrieval tokenizes only ASCII letters and digits, so non-English questions may return nothing.
- Do not add real credentials, personal data, production logs, or confidential company documents to the sample corpus.
- Do not expose the local API to the public internet without implementing and reviewing authentication, authorization, rate limiting, transport security, logging, and deployment controls.

## Current validation snapshot

148 automated tests passed on Python 3.12.16, including 41 scanner, integration and hardening tests. Compilation with compileall also passed.

A live macOS API smoke test using Ollama qwen3:1.7b returned HTTP 200, retrieved 2 chunks from 2 source documents, matched all 7 configured evidence phrases, and scanned both retrieved chunks without skipped documents. This is one successful test case, not proof of general RAG accuracy or prompt-injection resistance.

## Future improvements

- Map findings to original file line numbers by storing each chunk's start line.
- Measure precision and recall on a larger labelled corpus.
- Add authentication and rate limiting before any network exposure.
- Enforce tool permissions outside the LLM if agent tools are added.

## Learning objectives

Use this repository to demonstrate practical understanding of RAG data flow, retrieval provenance, prompt-injection test design, deterministic evidence checks, API validation, and regression testing. Treat all results as scoped lab observations rather than claims of complete security.


## Author

**Shivling Jangam**  
B.Tech AI & ML Student | Aspiring SOC Analyst

- GitHub: [shivling-jangam](https://github.com/shivling-jangam)
- LinkedIn: [Shivling Jangam](https://www.linkedin.com/in/shivling-jangam-55a37a415/)
