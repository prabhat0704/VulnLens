import tempfile
import unittest
from pathlib import Path
import httpx
from fastapi.testclient import TestClient
from vulnlens.config import Settings
from vulnlens.main import create_app
from vulnlens.models import normalize_cve
from vulnlens.storage import Store
from vulnlens.sources import Sources
from vulnlens.retrieval import Retriever
from vulnlens.agent import ResearchAgent

class SystemTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.settings=Settings(db=str(Path(self.tmp.name)/"test.sqlite"))
    def test_demo_api(self):
        with TestClient(create_app(self.settings)) as c:
            self.assertEqual(c.get("/health").json()["mode"],"demo")
            v=c.get("/cve/CVE-2021-44228").json()
            self.assertEqual(v["score"],10)
            self.assertTrue(v["kev"])
            self.assertEqual(c.get("/cve/invalid").status_code,422)
            a=c.post("/ask",json={"question":"Compare CVE-2021-44228 and CVE-2014-0160"}).json()
            self.assertEqual(a["generator"],"evidence-only (no LLM)")
            self.assertIn("CVE-2014-0160",[e["id"] for e in a["evidence"]])
            self.assertEqual(len(c.get("/history").json()),1)
            self.assertEqual(c.post("/ask",json={"question":"   "}).status_code,422)
    def test_retrieval(self):
        r=Retriever("lexical")
        for q,expected in [("SQL injection","K02"),("broken object authorization BOLA","K05"),("prompt injection LLM","K06"),("out of bounds read","K04"),("cross site scripting","K03")]:
            with self.subTest(q=q): self.assertEqual(r.search(q,1)[0].id,expected)
        self.assertEqual(r.search("zzzzzzzz"),[])
    def test_validation_and_permissions(self):
        store=Store(self.settings.db)
        a=ResearchAgent(self.settings,Sources(self.settings,store),Retriever("lexical"),store)
        for name,args in [("shell",{"command":"example"}),("lookup_cve",{"cve":"https://localhost"}),("search_knowledge",{"query":"test","url":"http://localhost"}),("search_knowledge",{"query":"x"*501})]:
            with self.subTest(name=name),self.assertRaises(ValueError): a.execute(name,args)
        with self.assertRaises(ValueError): normalize_cve("CVE-2021-abc")
    def test_live_mock_cache(self):
        settings=Settings(mode="live",db=self.settings.db)
        calls=[]
        def handler(req):
            calls.append(req.url.host)
            if req.url.host=="www.cisa.gov":
                return httpx.Response(200,json={"vulnerabilities":[{"cveID":"CVE-2021-44228","requiredAction":"Patch"}]})
            return httpx.Response(200,json={"vulnerabilities":[{"cve":{"descriptions":[{"lang":"en","value":"Example description"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL","version":"3.1"}}]},"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":True,"criteria":"example","versionEndExcluding":"2.0"}]}]}]}}]})
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            s=Sources(settings,Store(settings.db),client)
            rec=s.lookup("CVE-2021-44228")
            self.assertEqual(rec.score,9.8)
            self.assertTrue(rec.kev)
            self.assertIn("versionEndExcluding=2.0",rec.affected[0])
            s.lookup("CVE-2021-44228")
            self.assertEqual(len(calls),2)
    def test_kev_failure_is_unknown(self):
        settings=Settings(mode="live",db=self.settings.db)
        def handler(req):
            if req.url.host in {"www.cisa.gov","raw.githubusercontent.com"}: return httpx.Response(503)
            return httpx.Response(200,json={"vulnerabilities":[{"cve":{"descriptions":[]}}]})
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            self.assertIsNone(Sources(settings,Store(settings.db),client).lookup("CVE-2021-44228").kev)
    def test_kev_official_mirror_fallback(self):
        settings=Settings(mode="live",db=self.settings.db)
        calls=[]
        def handler(req):
            calls.append(req.url.host)
            if req.url.host=="www.cisa.gov":
                return httpx.Response(403)
            if req.url.host=="raw.githubusercontent.com":
                return httpx.Response(200,json={"count":1,"vulnerabilities":[{"cveID":"CVE-2021-44228","requiredAction":"Patch"}]})
            return httpx.Response(200,json={"vulnerabilities":[{"cve":{"id":"CVE-2021-44228","descriptions":[]}}]})
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            result=Sources(settings,Store(settings.db),client).lookup("CVE-2021-44228")
            self.assertTrue(result.kev)
            self.assertIn("raw.githubusercontent.com",result.provenance)
            self.assertEqual(calls,["services.nvd.nist.gov","www.cisa.gov","raw.githubusercontent.com"])

    def test_gemini_tool_loop_mock(self):
        settings=Settings(db=self.settings.db,gemini_key="fake-test-key")
        received=[]
        def handler(req):
            import json
            self.assertEqual(req.headers["x-goog-api-key"],"fake-test-key")
            received.append(json.loads(req.content))
            if len(received)==1:
                parts=[{"functionCall":{"name":"lookup_cve","args":{"cve":"CVE-2021-44228"}}}]
            else:
                self.assertIn("functionResponse",received[-1]["contents"][-1]["parts"][0])
                parts=[{"text":"Consult the vendor advisory [CVE-2021-44228]."}]
            return httpx.Response(200,json={"candidates":[{"content":{"role":"model","parts":parts}}]})
        store=Store(settings.db)
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            a=ResearchAgent(settings,Sources(settings,store),Retriever("lexical"),store,client)
            result=a.ask("Investigate the Log4j vulnerability")
            self.assertEqual(result.generator,settings.gemini_model)
            self.assertEqual(len(received),2)
            self.assertIn("CVE-2021-44228",[e.id for e in result.evidence])
    def test_no_evidence_rejects_ungrounded_generation(self):
        settings=Settings(db=self.settings.db,gemini_key="fake-test-key")
        def handler(req):
            return httpx.Response(200,json={"candidates":[{"content":{"parts":[{"text":"Unsupported answer without sources."}]}}]})
        store=Store(settings.db)
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            a=ResearchAgent(settings,Sources(settings,store),Retriever("lexical"),store,client)
            result=a.ask("zzzzzzzz")
            self.assertEqual(result.generator,"evidence-only (no LLM)")
            self.assertIn("No relevant evidence",result.answer)

    def test_invalid_citation_falls_back(self):
        settings=Settings(db=self.settings.db,gemini_key="fake-test-key")
        def handler(req):
            return httpx.Response(200,json={"candidates":[{"content":{"parts":[{"text":"Made up [K99]"}]}}]})
        store=Store(settings.db)
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            a=ResearchAgent(settings,Sources(settings,store),Retriever("lexical"),store,client)
            self.assertEqual(a.ask("SQL injection").generator,"evidence-only (no LLM)")

if __name__=="__main__": unittest.main()
