"""Run opt-in offline, semantic, and live verification without logging credentials.

Examples:
    python -m vulnlens.verify
    python -m vulnlens.verify --semantic --live
    python -m vulnlens.verify --gemini
"""
import argparse
import json
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from fastapi.testclient import TestClient
from .config import Settings
from .main import create_app
from .retrieval import Retriever
from .sources import DATA

def evaluate(mode):
    queries = json.loads((DATA / "evaluation_queries.json").read_text())
    started = perf_counter()
    retriever = Retriever(mode)
    setup_seconds = perf_counter() - started
    rows = []
    for q in queries:
        started = perf_counter()
        ids = [d.id for d in retriever.search(q["query"], 3)]
        expected = set(q["relevant"])
        hit_count = len(expected.intersection(ids))
        rows.append({"query": q["query"], "expected": sorted(expected), "retrieved": ids,
                     "recall_at_3": hit_count / len(expected) if expected else None,
                     "precision_at_3": hit_count / 3 if expected else None,
                     "hit_at_1": bool(ids and ids[0] in expected) if expected else None,
                     "abstained": not ids if not expected else None,
                     "latency_ms": round((perf_counter() - started)*1000, 2)})
    positive=[x for x in rows if x["expected"]]
    negative=[x for x in rows if not x["expected"]]
    n = len(positive)
    return {"status":"passed","n":len(rows),"positive_n":n,"negative_n":len(negative),"abstention_rate":round(sum(x["abstained"] for x in negative)/len(negative),3) if negative else None,"setup_seconds":round(setup_seconds,2),
            "mean_recall_at_3":round(sum(x["recall_at_3"] for x in positive)/n,3),
            "mean_precision_at_3":round(sum(x["precision_at_3"] for x in positive)/n,3),
            "top_1_hit_rate":round(sum(x["hit_at_1"] for x in positive)/n,3),
            "mean_query_latency_ms":round(sum(x["latency_ms"] for x in rows)/len(rows),2),
            "rows":rows}

def run(args):
    settings = Settings.from_env()
    result = {"lexical":evaluate("lexical")}
    with TemporaryDirectory() as folder:
        local = replace(settings,mode="demo",retriever="lexical",gemini_key="",db=str(Path(folder)/"demo.sqlite"))
        with TestClient(create_app(local)) as client:
            response = client.get("/cve/CVE-2021-44228")
            research = client.post("/ask",json={"question":"Compare CVE-2021-44228 and CVE-2014-0160","top_k":3})
            history = client.get("/history")
            ok = response.status_code==200 and research.status_code==200 and history.status_code==200 and len(history.json())==1
            result["offline_api"]={"status":"passed" if ok else "failed","http":[response.status_code,research.status_code,history.status_code]}
        if args.semantic:
            try:
                result["semantic"]=evaluate("semantic")
            except Exception as exc:
                # Intentionally omit full provider/HTTP exception contents.
                result["semantic"]={"status":"failed","error_type":type(exc).__name__}
        if args.live:
            live=replace(local,mode="live",db=str(Path(folder)/"live.sqlite"))
            try:
                with TestClient(create_app(live)) as client:
                    res=client.get("/cve/CVE-2021-44228")
                    data=res.json()
                    ok=res.status_code==200 and data.get("cve")=="CVE-2021-44228" and data.get("kev") is True
                    result["live"]={"status":"passed" if ok else "failed","http":res.status_code,
                                    "cve":data.get("cve"),"score":data.get("score"),
                                    "kev":data.get("kev"),"provenance":data.get("provenance")}
            except Exception as exc:
                result["live"]={"status":"failed","error_type":type(exc).__name__}
        if args.gemini:
            if not settings.gemini_key:
                result["gemini"]={"status":"blocked","reason":"Configure GEMINI_API_KEY locally; never commit it."}
            else:
                ai=replace(local,gemini_key=settings.gemini_key)
                try:
                    with TestClient(create_app(ai)) as client:
                        res=client.post("/ask",json={"question":"Use the lookup_cve tool to research Log4Shell (the Log4j vulnerability), then explain defensive actions with evidence citations.","top_k":3})
                        data=res.json()
                        ok=(res.status_code==200 and data.get("generator")==settings.gemini_model
                            and "lookup_cve" in data.get("tool_trace", []))
                        result["gemini"]={"status":"passed" if ok else "failed","http":res.status_code,
                                         "generator":data.get("generator"),"tool_trace":data.get("tool_trace")}
                except Exception as exc:
                    result["gemini"]={"status":"failed","error_type":type(exc).__name__}
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--semantic",action="store_true")
    parser.add_argument("--live",action="store_true")
    parser.add_argument("--gemini",action="store_true")
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    result=run(args)
    output=json.dumps(result,indent=2)
    print(output)
    if args.output:
        args.output.write_text(output+"\n",encoding="utf-8")
    return int(any(x["status"]!="passed" for x in result.values()))

if __name__=="__main__":
    raise SystemExit(main())
