from __future__ import annotations
import json,sqlite3,threading
from typing import Any,Protocol

class Store(Protocol):
    def get(self,coll:str,key:str)->dict|None: ...
    def put(self,coll:str,key:str,val:dict)->None: ...
    def delete(self,coll:str,key:str)->None: ...
    def all(self,coll:str)->list[dict]: ...

class MemoryStore:
    def __init__(self): self._d:dict[str,dict[str,dict]]={}; self._l=threading.Lock()
    def get(self,coll,key):
        with self._l: v=self._d.get(coll,{}).get(key); return dict(v) if v else None
    def put(self,coll,key,val):
        with self._l: self._d.setdefault(coll,{})[key]=dict(val)
    def delete(self,coll,key):
        with self._l: self._d.get(coll,{}).pop(key,None)
    def all(self,coll):
        with self._l: return [dict(v) for v in self._d.get(coll,{}).values()]
    def keys(self,coll):
        with self._l: return list(self._d.get(coll,{}).keys())

class SqliteStore:
    """Durable default for small apps. Swap for Postgres by implementing Store."""
    def __init__(self,path:str):
        self._l=threading.Lock(); self.db=sqlite3.connect(path,check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS kv(coll TEXT,key TEXT,val TEXT,PRIMARY KEY(coll,key))"); self.db.commit()
    def get(self,coll,key):
        with self._l:
            r=self.db.execute("SELECT val FROM kv WHERE coll=? AND key=?",(coll,key)).fetchone()
            return json.loads(r[0]) if r else None
    def put(self,coll,key,val):
        with self._l:
            self.db.execute("INSERT OR REPLACE INTO kv VALUES(?,?,?)",(coll,key,json.dumps(val))); self.db.commit()
    def delete(self,coll,key):
        with self._l: self.db.execute("DELETE FROM kv WHERE coll=? AND key=?",(coll,key)); self.db.commit()
    def all(self,coll):
        with self._l: return [json.loads(r[0]) for r in self.db.execute("SELECT val FROM kv WHERE coll=?",(coll,))]
    def keys(self,coll):
        with self._l: return [r[0] for r in self.db.execute("SELECT key FROM kv WHERE coll=?",(coll,))]
