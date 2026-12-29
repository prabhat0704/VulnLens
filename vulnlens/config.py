from dataclasses import dataclass
import os
from dotenv import load_dotenv

load_dotenv()

@dataclass(frozen=True)
class Settings:
    mode: str = "demo"
    retriever: str = "lexical"
    db: str = ".runtime/vulnlens.sqlite"
    gemini_key: str = ""
    gemini_model: str = "gemini-3.5-flash-lite"
    nvd_key: str = ""

    @classmethod
    def from_env(cls):
        mode = os.getenv("VULNLENS_MODE", "demo")
        retriever = os.getenv("VULNLENS_RETRIEVER", "lexical")
        if mode not in {"demo", "live"} or retriever not in {"lexical", "semantic"}:
            raise ValueError("Invalid mode or retriever configuration")
        return cls(mode, retriever, os.getenv("VULNLENS_DB", ".runtime/vulnlens.sqlite"),
                   os.getenv("GEMINI_API_KEY", ""), os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite"),
                   os.getenv("NVD_API_KEY", ""))
