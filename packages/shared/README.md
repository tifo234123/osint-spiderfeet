# sentinelforge-shared

The Python package `sentinelforge_shared`, which `apps/api` and `apps/worker` both import. It holds the Pydantic wire models (`schemas.py`), the `SharedSettings` object that parses the environment (`config.py`), and the `LLMRouter` (`llm_router.py`), the only way the platform calls a model.

Model ids never appear in this package. A role's provider, model and effort come from `LLM_<ROLE>_PROVIDER`, `LLM_<ROLE>_MODEL` and `LLM_<ROLE>_EFFORT`. A fallback provider's model comes from `LLM_FALLBACK_<PROVIDER>_MODEL`, and the router skips a fallback provider that has no model set.

```bash
uv run --extra dev pytest -q
uv run --extra dev ruff check .
uv run --extra dev mypy sentinelforge_shared
```

`fixtures/synthetic_breach_sample.json` is entirely synthetic. Addresses use the RFC 2606 reserved domains, and the hashes are placeholders that match no real password.
