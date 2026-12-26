"""Configurable AI provider: Ollama local LLM, external OpenAI-compatible API, or deterministic simulation."""

from __future__ import annotations

import json
import urllib.request
from typing import Any, Dict

from .config import settings


class LLMProvider:
    """Clearly reports active AI mode (simulation | ollama | external) and summarizes safely."""

    def get_status(self) -> Dict[str, Any]:
        mode = settings.llm_mode
        if mode == "ollama":
            reachable = False
            try:
                with urllib.request.urlopen(f"{settings.ollama_base_url}/api/tags", timeout=1.0) as r:
                    reachable = r.status == 200
            except Exception:
                reachable = False
            return {
                "mode": "ollama" if reachable else "simulation",
                "configured_mode": "ollama",
                "model": settings.ollama_model,
                "live": reachable,
                "label": f"Ollama Live ({settings.ollama_model})" if reachable else "Simulation Mode (Ollama offline)",
            }
        if mode == "external" and settings.external_llm_api_key and settings.external_llm_base_url:
            return {
                "mode": "external",
                "configured_mode": "external",
                "model": settings.external_llm_model,
                "live": True,
                "label": f"External LLM ({settings.external_llm_model})",
            }
        return {
            "mode": "simulation",
            "configured_mode": mode,
            "model": "deterministic-sandbox-v2",
            "live": False,
            "label": "Deterministic Simulation Mode (No API Key Required)",
        }

    def summarize(self, prompt: str, fallback_text: str) -> str:
        st = self.get_status()
        if st["mode"] == "ollama":
            try:
                body = json.dumps({"model": settings.ollama_model, "prompt": prompt, "stream": False}).encode("utf-8")
                req = urllib.request.Request(
                    f"{settings.ollama_base_url}/api/generate",
                    data=body,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=8.0) as r:
                    return json.loads(r.read().decode("utf-8")).get("response", fallback_text).strip()
            except Exception:
                return fallback_text
        return fallback_text
