from contextlib import asynccontextmanager
from datetime import date
from typing import Literal
from fastapi import FastAPI, HTTPException, Query
from .config import Settings
from .models import AskRequest, Answer, Vulnerability, DiscoveryPage, normalize_cve
from .storage import Store
from .sources import Sources, SourceError
from .retrieval import Retriever
from .agent import ResearchAgent

def create_app(settings=None):
    settings=settings or Settings.from_env()
    @asynccontextmanager
    async def lifespan(app):
        store=Store(settings.db)
        sources=Sources(settings,store)
        agent=ResearchAgent(settings,sources,Retriever(settings.retriever),store)
        app.state.agent=agent
        try: yield
        finally:
            sources.client.close()
            agent.client.close()
    app=FastAPI(title="VulnLens",version="0.1.0",lifespan=lifespan)
    @app.get("/health")
    def health():
        return {"status":"ok","mode":settings.mode,"retriever":settings.retriever,"llm_configured":bool(settings.gemini_key)}
    @app.get("/cve/{cve}",response_model=Vulnerability)
    def lookup(cve:str):
        try: return app.state.agent.sources.lookup(normalize_cve(cve))
        except ValueError: raise HTTPException(422,"Invalid CVE identifier")
        except SourceError as exc: raise HTTPException(502,str(exc))
    @app.get("/discover",response_model=DiscoveryPage)
    def discover(keyword:str=Query("",max_length=120), severity:Literal["LOW","MEDIUM","HIGH","CRITICAL"]|None=None,
                 cwe:str|None=Query(None,pattern=r"^CWE-[0-9]{1,6}$"), kev_only:bool=False,
                 published_from:date|None=None,published_to:date|None=None,
                 offset:int=Query(0,ge=0,le=10000),limit:int=Query(10,ge=1,le=20)):
        try:
            return app.state.agent.sources.discover(keyword,severity,cwe,kev_only,published_from,published_to,offset,limit)
        except ValueError as exc: raise HTTPException(422,str(exc))
        except SourceError as exc: raise HTTPException(502,str(exc))
    @app.post("/ask",response_model=Answer)
    def ask(req:AskRequest):
        return app.state.agent.ask(req.question,req.top_k)
    @app.get("/history")
    def history(limit:int=Query(20,ge=1,le=50)):
        return app.state.agent.store.history(limit)
    return app

app=create_app()
