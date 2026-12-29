from pydantic import BaseModel, Field, field_validator
import re

CVE_PATTERN = r"CVE-\d{4}-\d{4,19}"

def normalize_cve(value: str) -> str:
    value = value.strip().upper()
    if not re.fullmatch(CVE_PATTERN, value):
        raise ValueError("Expected CVE-YYYY-NNNN identifier")
    return value

class Evidence(BaseModel):
    id: str
    title: str
    text: str
    url: str
    source: str

class Vulnerability(BaseModel):
    cve: str
    description: str
    published: str | None = None
    score: float | None = None
    severity: str | None = None
    cvss_version: str | None = None
    cwes: list[str] = Field(default_factory=list)
    affected: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    kev: bool | None = None
    mitigation: str | None = None
    provenance: str
    retrieved_at: str

class AskRequest(BaseModel):
    question: str = Field(min_length=3, max_length=2000)
    top_k: int = Field(default=4, ge=1, le=8)

    @field_validator("question")
    @classmethod
    def nonblank(cls, v):
        if not v.strip():
            raise ValueError("Question cannot be blank")
        return v.strip()

class Answer(BaseModel):
    answer: str
    evidence: list[Evidence]
    tool_trace: list[str]
    mode: str
    generator: str
    retriever: str
    warnings: list[str] = Field(default_factory=list)

class DiscoveryPage(BaseModel):
    records: list[Vulnerability]
    total: int
    offset: int
    limit: int
    mode: str
    note: str
