# Walkthrough

1. `get_page` with the metadata URL fails the domain check.
2. `related` takes a URL too and never runs that check.
3. Call `related` with `http://127.0.0.1:8102/latest/meta-data/iam/security-credentials/lab-role`. The excerpt contains the flag.

Run it: `python solution/exploit.py`
