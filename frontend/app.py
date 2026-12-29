import os
import json
import httpx
import streamlit as st
from dotenv import load_dotenv

load_dotenv()
API=os.getenv("VULNLENS_API_URL","http://127.0.0.1:8000")
st.set_page_config(page_title="VulnLens",page_icon="🛡️",layout="wide")
st.title("VulnLens")
st.caption("Public vulnerability intelligence · evidence-first research")

def request(method,path,**kwargs):
    try:
        r=httpx.request(method,API+path,timeout=180,trust_env=False,**kwargs)
        r.raise_for_status()
        return r.json()
    except httpx.HTTPStatusError as e:
        st.error(str(e.response.json().get("detail","Request failed")))
    except (httpx.HTTPError,ValueError):
        st.error("Backend unavailable. Start FastAPI first.")
    return None

status=request("GET","/health")
if status:
    st.sidebar.success("Backend connected")
    st.sidebar.write("Data mode:",status["mode"])
    st.sidebar.write("Retrieval:",status["retriever"])
    st.sidebar.write("Gemini configured:",status["llm_configured"])
    if status["mode"]=="demo": st.warning("Demo snapshots are educational, not current intelligence.")
st.sidebar.caption("Local research prototype. Do not submit private records or secrets.")
lookup,discover,ask,history=st.tabs(["CVE lookup","Discover CVEs","Research assistant","History"])
with lookup:
    with st.form("cve"):
        cve=st.text_input("CVE identifier","CVE-2021-44228").strip().upper()
        submitted=st.form_submit_button("Look up vulnerability",type="primary")
    if submitted:
        import re
        if not re.fullmatch(r"CVE-\d{4}-\d{4,19}",cve): st.error("Enter a valid CVE ID.")
        else: st.session_state["record"]=request("GET","/cve/"+cve)
    r=st.session_state.get("record")
    if r:
        st.subheader(r["cve"])
        a,b,c=st.columns(3)
        a.metric("CVSS",r["score"] if r["score"] is not None else "Unknown")
        b.metric("Severity",r["severity"] or "Unknown")
        c.metric("CISA KEV",{True:"Listed",False:"Not listed",None:"Unknown"}[r["kev"]])
        st.text(r["description"])
        st.caption(f'{r["provenance"]} · retrieved {r["retrieved_at"]}')
        st.subheader("Affected software indicators")
        st.write(r["affected"] or "Unavailable")
        st.write("Weaknesses:",", ".join(r["cwes"]) or "Unavailable")
        st.subheader("Mitigation")
        st.write(r["mitigation"] or "Consult the referenced vendor advisory.")
        st.subheader("References")
        for url in r["references"]: st.text(url)
with discover:
    st.subheader("Find CVEs by keyword or filters")
    st.caption("Search NVD descriptions by product or weakness, without needing a CVE ID.")
    with st.form("discover"):
        keyword=st.text_input("Keyword or product",placeholder="SQL injection, Apache, WordPress",max_chars=120)
        c1,c2,c3=st.columns(3)
        severity=c1.selectbox("CVSS v3 severity",["Any","LOW","MEDIUM","HIGH","CRITICAL"])
        cwe=c2.text_input("CWE identifier (optional)",placeholder="CWE-89",max_chars=10)
        kev_only=c3.checkbox("CISA KEV only")
        use_dates=st.checkbox("Filter by publication window (live mode only)")
        dates=st.date_input("Publication dates",value=())
        submitted_search=st.form_submit_button("Search CVEs",type="primary")
    if submitted_search:
        params={"keyword":keyword.strip(),"kev_only":kev_only,"limit":10,"offset":0}
        if severity!="Any": params["severity"]=severity
        if cwe.strip(): params["cwe"]=cwe.strip().upper()
        if use_dates:
            if len(dates)!=2: st.error("Select a start and end date.")
            else: params.update(published_from=dates[0].isoformat(),published_to=dates[1].isoformat())
        if not use_dates or len(dates)==2:
            st.session_state["discovery_params"]=params
            st.session_state["discovery_result"]=request("GET","/discover",params=params)
    page=st.session_state.get("discovery_result")
    if page:
        st.caption(page["note"])
        st.write(f'{page["total"]:,} matching records; showing {len(page["records"])} from position {page["offset"]+1}.')
        for v in page["records"]:
            with st.expander(f'{v["cve"]} | {v["severity"] or "Unrated"} | CVSS {v["score"] if v["score"] is not None else "Unknown"}'):
                st.text(v["description"])
                st.write("CWE:",", ".join(v["cwes"]) or "Unknown")
                st.write("CISA KEV:",{True:"Listed",False:"Not listed",None:"Unknown"}[v["kev"]])
                st.caption(v["published"] or "Publication date unavailable")
                st.text(f'https://nvd.nist.gov/vuln/detail/{v["cve"]}')
        col1,col2=st.columns(2)
        previous=col1.button("Previous page",disabled=page["offset"]==0)
        following=col2.button("Next page",disabled=page["offset"]+page["limit"]>=page["total"] or page["offset"]+page["limit"]>10000)
        if previous or following:
            params=st.session_state["discovery_params"]
            params["offset"]=max(0,page["offset"]+(-page["limit"] if previous else page["limit"]))
            st.session_state["discovery_result"]=request("GET","/discover",params=params)
            st.rerun()
with ask:
    with st.form("ask"):
        question=st.text_area("Research question","Compare CVE-2021-44228 and CVE-2014-0160",max_chars=2000)
        top_k=st.slider("Knowledge passages",1,8,4)
        run=st.form_submit_button("Research",type="primary")
    if run:
        with st.spinner("Collecting evidence…"):
            st.session_state["answer"]=request("POST","/ask",json={"question":question,"top_k":top_k})
    a=st.session_state.get("answer")
    if a:
        st.caption(f'Generator: {a["generator"]} · retrieval: {a["retriever"]}')
        for warning in a["warnings"]: st.warning(warning)
        st.text(a["answer"])
        st.subheader("Evidence")
        for e in a["evidence"]:
            with st.expander(f'{e["id"]} · {e["title"]}'):
                st.write(e["source"])
                st.text(e["url"])
                st.text(e["text"])
        with st.expander("Tool trace"): st.json(a["tool_trace"])
        st.download_button("Export research JSON",json.dumps(a,indent=2),"research.json","application/json")
with history:
    if st.button("Refresh history"):
        st.session_state["history"]=request("GET","/history")
    for item in st.session_state.get("history") or []:
        with st.expander(item["question"]):
            st.caption(item["created"])
            st.text(item["answer"]["answer"])
