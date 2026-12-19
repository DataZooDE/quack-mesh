# 06 — Python Client

Shows a clean Python `duckdb` client connecting to a mesh coordinator (`hub`),
running a 2-hop federated join between `plant_17.mes.batches` and local
`lims.results` into Python `dict` records, and inspecting `mesh_trace()` and
`mesh_status()`.

Run standalone:

```bash
python3 examples/06_python_client/client.py
```

See [Guide 01: Getting Started](../../docs/guides/01-getting-started.md).
