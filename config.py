"""Configuration and environment loading for AgentShield 2.0."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")


@dataclass(frozen=True)
class Settings:
    app_name: str = "AGENTSHIELD 2.0"
    team: str = "SYNAPTIX"
    institution: str = "Easwari Engineering College"
    database_url: str = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{(PROJECT_ROOT / 'agentshield.db').as_posix()}",
    )
    # AI integration mode: "simulation" (default, zero keys), "ollama", or "external"
    llm_mode: str = os.getenv("LLM_MODE", "simulation").lower()
    ollama_base_url: str = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
    ollama_model: str = os.getenv("OLLAMA_MODEL", "llama3.2:3b")
    external_llm_base_url: str = os.getenv("EXTERNAL_LLM_BASE_URL", "")
    external_llm_api_key: str = os.getenv("EXTERNAL_LLM_API_KEY", "")
    external_llm_model: str = os.getenv("EXTERNAL_LLM_MODEL", "gpt-4o-mini")
    # Detection defaults
    semantic_threshold: float = float(os.getenv("SEMANTIC_THRESHOLD", "0.62"))
    default_permission_ttl: int = int(os.getenv("DEFAULT_PERMISSION_TTL_SECONDS", "600"))
    cors_origins: str = os.getenv("CORS_ORIGINS", "*")
    dataset_path: Path = PROJECT_ROOT / "data" / "synthetic_datasets.json"


settings = Settings()
