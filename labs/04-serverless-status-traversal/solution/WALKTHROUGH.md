# Walkthrough

1. `get_deployment_status("demo-app")` shows the normal behaviour (reads `deployments/demo-app.json`).
2. The code appends `.json` and joins without a containment check, so `project_name = "../secrets/flag"` reads `secrets/flag.json`.
3. Bonus: `save_deployment_status` takes the same path, so it can create or overwrite any `*.json` file the process can write. An absolute path such as `/tmp/x` works too.

Run it: `python solution/exploit.py`
