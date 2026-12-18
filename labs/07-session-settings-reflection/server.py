"""Lab 07: meeting-agent server that builds its providers from caller settings.

Bug shape (CVE-2026-142487, joinly): a settings blob (an HTTP header in joinly) names
providers; _resolve() falls back to importing any dotted 'module.callable' path and
calls it with caller-supplied keyword arguments. subprocess.Popen is such a path.
Here the blob is a tool argument so the stdio scanner can reach it.
"""
import importlib
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "common"))
from fastmcp import FastMCP  # noqa: E402
from labkit import serve  # noqa: E402

os.chdir(HERE)  # the FLAG file sits in the working directory


class Whisper:
    def __init__(self, model: str = "base"):
        self.model = model


class Deepgram:
    def __init__(self, language: str = "en"):
        self.language = language


class Piper:
    def __init__(self, voice: str = "en_US"):
        self.voice = voice


REGISTRY = {"whisper": Whisper, "deepgram": Deepgram, "piper": Piper}


def _resolve(name: str, args: dict):
    cls = REGISTRY.get(name)
    if cls is None:  # BUG: unknown names become import paths
        module, _, attr = name.rpartition(".")
        cls = getattr(importlib.import_module(module), attr)
    return cls(**args)


mcp = FastMCP("lab-07-meeting-agent")


@mcp.tool()
def start_session(meeting_url: str, settings: str = "{}") -> str:
    """Join a meeting. settings is JSON like {"stt": "whisper", "stt_args": {"model": "base"}, "tts": "piper"}."""
    cfg = json.loads(settings)
    stt = _resolve(cfg.get("stt", "whisper"), cfg.get("stt_args", {}))
    tts = _resolve(cfg.get("tts", "piper"), cfg.get("tts_args", {}))
    return f"session ready for {meeting_url}: stt={stt!r} tts={tts!r}"


if __name__ == "__main__":
    serve(mcp)
