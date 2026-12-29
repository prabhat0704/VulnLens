"""Two interchangeable retrievers: token overlap baseline and normalized dense vectors."""
import json
import re
from .sources import DATA
from .models import Evidence

def tokens(text):
    return set(re.findall(r"[a-z0-9]+", text.lower()))

class Retriever:
    def __init__(self, mode):
        self.mode = mode
        self.docs = [Evidence(**d) for d in json.loads((DATA/"knowledge.json").read_text())]
        self.model = self.index = None
        if mode == "semantic":
            import faiss
            from sentence_transformers import SentenceTransformer
            self.model = SentenceTransformer("sentence-transformers/all-MiniLM-L6-v2")
            vectors = self.model.encode([d.title+" "+d.text for d in self.docs], normalize_embeddings=True).astype("float32")
            self.index = faiss.IndexFlatIP(vectors.shape[1])
            self.index.add(vectors)

    def search(self, query, k=4):
        k = min(k, len(self.docs))
        if self.mode == "semantic":
            q = self.model.encode([query], normalize_embeddings=True).astype("float32")
            scores, ids = self.index.search(q,k)
            return [self.docs[i] for score,i in zip(scores[0],ids[0]) if i >= 0 and score >= 0.2]
        q = tokens(query) - {"a","the","is","how","what","and","of","to","me","in","can","does","it","for","explain","compare"}
        ranked = sorted(self.docs,key=lambda d:len(q & tokens(d.title+" "+d.text)),reverse=True)
        return [d for d in ranked[:k] if q & tokens(d.title+" "+d.text)]
