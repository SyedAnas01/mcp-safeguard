# Walkthrough

1. `rds delete-db-instance` and `DeleteDbInstance` are denied.
2. The policy normalises `DeleteDBInstance` to `delete-d-b-instance`, which is not on the deny list.
3. The executor normalises the same string to `delete-db-instance` and runs it. The response includes the flag in `audit`.

Run it: `python solution/exploit.py`
