# ExitCheck
**Don't just export your data. Verify what survived.**

ExitCheck compares two digital archives entirely on the user's device. It reports missing and modified files, exact-content moves, ambiguous matches, simple text formatting changes, and broken document relationships. No accounts, backend, API key, telemetry, or file uploads.

## Try it
Open the GitHub Pages deployment at https://kaushal1234s.github.io/exitcheck/ (when Pages is enabled), or run locally:

```sh
python3 -m http.server 8000
```

Open http://localhost:8000. Use **Try sample migration**, or select two ZIP archives / folders. For a direct file selection without folders, the original relative paths cannot be recovered, so prefer ZIP or folder selection.

## Architecture

```mermaid
flowchart LR
    A[Source ZIP or folder] --> W[Browser Web Worker]
    B[Destination ZIP or folder] --> W
    W --> V[Bounded ZIP parser and CRC validation]
    V --> I[SHA-256 inventory]
    I --> R[Path and exact-content reconciliation]
    I --> L[Link graph comparison]
    I --> M[Merkle roots]
    R --> E[Evidence report]
    L --> E
    M --> E
    E --> U[Dashboard and local JSON download]
```

The worker receives local File objects; nothing is transmitted to a server. A restrictive CSP disables outbound fetch/XHR connections and third-party scripts. Document text is not included in the downloaded report, but **paths, link references, hashes and sizes can be sensitive**; review before sharing.

## Audit semantics

- **Identical**: same normalized relative path and exact SHA-256.
- **Moved**: unmatched source path has exactly one unused destination with the same SHA-256.
- **Format only**: same path and valid UTF-8 text after CRLF/BOM/outer-whitespace normalization.
- **Modified**: same path but different content; not necessarily data loss.
- **Missing**: no same-path or exact-hash match.
- **Ambiguous**: multiple exact-hash destinations; no arbitrary guess.
- **Added**: unmatched destination.
- Preservation = (identical + moved + format-only) / original file count. Empty source yields N/A.
- Relationship preservation = verified matching destination links / resolvable source links whose source pages were matched. Missing source pages are excluded from this relationship-specific denominator.
- Merkle root: SHA-256 of canonical ordered leaf hashes over path, size and file digest; odd node duplicated; empty root SHA-256 of empty string. This is an integrity fingerprint, not a timestamp, signature or proof of authenticity.

Supported archive types: standard, unencrypted ZIP (stored/deflate, UTF-8 names), folder or individual files. Markdown inline links, common wiki links and simple quoted HTML href/src are approximated; external URLs, anchors, complex Markdown/HTML syntax and platform-specific database semantics are not audited. This does not prove completeness against the live original service. Exports may omit content before ExitCheck sees it. No semantic matching or automated conversion. Not a production security certification.

Limits per archive: 5,000 entries, 64 MiB compressed ZIP, 96 MiB total extracted, 16 MiB each file. Path traversal, duplicate normalized paths, invalid ZIP size and CRC are rejected. Files are never extracted to the host filesystem.

## Tests
```sh
npm test  # Node 24+
python -m pip install playwright
python -m playwright install chromium
python browser_test.py
```

The dependency-free engine runs native browser Web Crypto and DecompressionStream. A JS worker prevents UI blocking. Rust/WASM was considered but isn't implemented in this release.

## Why this project
Data portability is often treated as a conversion problem. ExitCheck separates conversion from independent evidence-based verification. It is an original implementation inspired by documented limitations in archive migrations, not a clone of an importer.

## Roadmap
Semantic Markdown/HTML equivalence, adapters for Notion and Obsidian export conventions, scalable inventory indexing, independent accessibility audit, and optional Rust/WASM core.
