"""Restricted public demonstration. No Gemini credentials, external backend, or shared history."""
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from time import monotonic
import sys
import streamlit as st

sys.path.insert(0,str(Path(__file__).resolve().parent))
from vulnlens.config import Settings
from vulnlens.sources import Sources, SourceError
from vulnlens.storage import Store
from vulnlens.retrieval import Retriever
from vulnlens.models import normalize_cve

st.set_page_config(page_title="VulnLens | Public Demo",layout="wide")
st.title("VulnLens")
st.caption("Vulnerability intelligence | Restricted public demo")
st.info("This free demonstration retrieves public evidence. Gemini generation, semantic embeddings and shared research history are disabled. The full AI-enabled version runs locally.")
st.sidebar.markdown("[Source code and local setup](https://github.com/prabhat0704/VulnLens)")
st.sidebar.caption("Do not enter private data, credentials or internal asset details.")

class DemoResources:
    def __init__(self):
        self.directory=TemporaryDirectory()
        settings=Settings(mode="live",db=str(Path(self.directory.name)/"demo.sqlite"),gemini_key="",nvd_key="")
        self.sources=Sources(settings,Store(settings.db))
        self.retriever=Retriever("lexical")
        self.lock=Lock()
        self.last_request=None

    def limited(self,operation):
        # One NVD-facing operation per 7 seconds across sessions in this process.
        with self.lock:
            now=monotonic()
            if self.last_request is not None and now-self.last_request<7:
                raise RuntimeError("Public request limit reached. Wait seven seconds and try again.")
            self.last_request=now
            return operation()

@st.cache_resource
def resources():
    return DemoResources()

r=resources()
lookup,discover,learn=st.tabs(["CVE lookup","Discover CVEs","Security concepts"])
def show(record):
    st.subheader(record.cve)
    a,b,c=st.columns(3)
    a.metric("CVSS",record.score if record.score is not None else "Unknown")
    b.metric("Severity",record.severity or "Unknown")
    c.metric("CISA KEV",{True:"Listed",False:"Not listed",None:"Unknown"}[record.kev])
    st.text(record.description)
    st.caption(record.provenance)
    st.write("Weaknesses:",", ".join(record.cwes) or "Unknown")
    st.text(record.mitigation or "Consult the vendor advisory for remediation.")
    st.markdown(f"[NVD record](https://nvd.nist.gov/vuln/detail/{record.cve})")
with lookup:
    with st.form("lookup"):
        cve=st.text_input("CVE identifier",value="CVE-2021-44228",max_chars=28)
        go=st.form_submit_button("Look up vulnerability")
    if go:
        try:
            id=normalize_cve(cve)
            st.session_state["public_record"]=r.limited(lambda:r.sources.lookup(id))
        except (ValueError,SourceError,RuntimeError) as exc:
            st.session_state.pop("public_record",None)
            st.warning(str(exc))
    if "public_record" in st.session_state: show(st.session_state["public_record"])
with discover:
    with st.form("discover"):
        keyword=st.text_input("Keyword or product",placeholder="SQL injection",max_chars=120)
        severity=st.selectbox("CVSS v3 severity",["Any","LOW","MEDIUM","HIGH","CRITICAL"])
        kev=st.checkbox("CISA KEV only")
        go=st.form_submit_button("Find CVEs")
    if go:
        try:
            st.session_state["public_page"]=r.limited(lambda:r.sources.discover(keyword, None if severity=="Any" else severity,kev_only=kev,limit=5))
        except (ValueError,SourceError,RuntimeError) as exc:
            st.session_state.pop("public_page",None)
            st.warning(str(exc))
    page=st.session_state.get("public_page")
    if page:
        st.caption(f"{page.total:,} matches. Showing at most five records; {page.note}")
        for rec in page.records:
            with st.expander(rec.cve+" | "+(rec.severity or "Unknown")): show(rec)
with learn:
    with st.form("learn"):
        question=st.text_input("Security concept",placeholder="What is RCE?",max_chars=200)
        go=st.form_submit_button("Find evidence")
    if go:
        st.session_state["public_docs"]=r.retriever.search(question,3)
    if "public_docs" in st.session_state:
        docs=st.session_state["public_docs"]
        if not docs: st.info("No relevant evidence found. Try more specific security terminology.")
        for d in docs:
            st.subheader(d.title)
            st.write(d.text)
            st.caption(d.source)
            st.markdown(f"[Source reference]({d.url})")
