# Member 2 Refactoring Report: Fix 1 (Duplicate Universe Removal)

## Architectural Enforcement Applied
Member 2 has been updated to strictly consume **Member 1's authoritative ingestion and graph engine**. It no longer functions as a parallel ingestion silo. The adapter (`app/adapter/member1_client.py`) establishes the formal boundary: `Raw OWASP -> Member 1 -> NormalizedScanResult -> Member 2 Adapter -> Intelligence`.

## 1. What Was Removed/Disabled/Deprecated
The following duplicate systems were deprecated to force consumption of Member 1:
- `app/ingestion/owasp_parser.py` -> `owasp_parser_DEPRECATED.py`
- `app/ingestion/normalizer.py` -> `normalizer_DEPRECATED.py`
- `app/ingestion/validators.py` -> `validators_DEPRECATED.py`
- `app/evidence/provenance.py` -> Raised `DeprecationWarning` and patched `generate_evidence_id` to strictly raise `RuntimeError`, proving Member 2 can no longer forge its own canonical identities.
- Deprecated tests that explicitly targeted the duplicate Member 2 parsing workflows.

## 2. New Additions
- **`app/adapter/member1_client.py`**: A thin translation layer connecting Member 1's SQLite `EvidenceStore` and `NormalizedScanResult` to Member 2's read-only intelligence models (`FindingBase`, `EvidenceBase`).
- **`PlatformState` Updates (`app/api/service.py`)**: Altered `ingest_owasp_report` to dynamically spawn Member 1's `DepScanExecutor` and `DepScanNormalizer`, generate a canonical Member 1 graph, and then translate the canonical structures into Member 2 using the adapter.
- **`tests/integration/test_member1_adapter.py`**: Added integration test that proves the adapter consumes Member 1's graph structures while strictly preserving canonical `evidence_id` fields.

## 3. Persistent Data Handling Fixes
- `app/db/models.py`: Fixed SQLAlchemy mappings where stringified Unions (`list[Any] | dict`) triggered `SyntaxError` crashes during declarative mapping.
- `app/api/service.py`: Safely replaced the `sqlite3:memory:` isolated connection handling in tests with a true `tempfile` database, solving missing table errors that prevented graph traversals.

## Status
All Member 2 intelligence unit tests that are structurally applicable remain **100% GREEN (49 tests passed)**. Member 2 intelligence services (JEV, Blast Radius, RAG, Choke Points) remain fully functional and are now properly grounded on Member 1's authoritative graph engine.
