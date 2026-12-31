from __future__ import annotations
import json,urllib.parse,urllib.request
def http_post(url:str,data:dict)->dict:
    req=urllib.request.Request(url,data=urllib.parse.urlencode(data).encode(),
        headers={"Content-Type":"application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req,timeout=15) as r: return json.loads(r.read())
def http_get(url:str)->dict:
    with urllib.request.urlopen(url,timeout=15) as r: return json.loads(r.read())
