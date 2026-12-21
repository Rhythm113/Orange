<!--
  Orange - static analyser (Part 1): source code to a YAML test plan
  Author: Rhythm113
-->
# Schemas

| File | What it is | Source |
|------|------------|--------|
| `orange-plan.schema.json` | JSON Schema of `orange-plan.yaml`, schema version 1.0 | Generated from `crates/orange-core/src/plan.rs`. Do not edit by hand. |
| `openapi-3.1-schema-2022-10-07.json` | The official JSON Schema for OpenAPI 3.1 documents | Vendored, unchanged, from `https://spec.openapis.org/oas/3.1/schema/2022-10-07` on 2026-12-22 (PLAN D10) |

## Regenerating the plan schema

After a change to the plan types:

```bash
cargo run -p orange-cli -- schema --out schemas/orange-plan.schema.json
```

The test `schema_file_current` fails while the file and the types differ.

## Pins

| File | SHA-256 |
|------|---------|
| `openapi-3.1-schema-2022-10-07.json` | `da01ba28852cac0de53893797cb8d1942bc3b05084f526dcc216717dec314ed0` |

The vendored file is used only by tests, to check that every `openapi.yaml`
Orange writes is a valid OpenAPI 3.1 document. It validates the document
structure; it does not check the JSON Schema objects inside it in depth.
