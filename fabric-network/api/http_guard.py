"""Bound request bodies and reject ambiguous JSON before invoking business code."""
import json
from starlette.formparsers import MultiPartException
from starlette.responses import JSONResponse


class BodyLimitExceeded(MultiPartException):
    pass


def strict_json(raw):
    def pairs(items):
        result = {}
        for key,value in items:
            if key in result: raise ValueError("duplicate JSON field")
            result[key] = value
        return result
    def constant(_): raise ValueError("nonfinite JSON number")
    value = json.loads(raw,object_pairs_hook=pairs,parse_constant=constant)
    def validate(item,depth=0):
        if depth>64: raise ValueError("JSON nesting too deep")
        if isinstance(item,str):
            item.encode("utf-8")
            if "\0" in item: raise ValueError("NUL in JSON string")
        elif isinstance(item,dict):
            for key,value in item.items(): validate(key,depth+1);validate(value,depth+1)
        elif isinstance(item,list):
            for value in item: validate(value,depth+1)
    validate(value)
    return value


class RequestGuard:
    def __init__(self,app,upload_bytes=10*1024*1024):
        self.app,self.upload_bytes=app,upload_bytes

    async def __call__(self,scope,receive,send):
        if scope["type"]!="http": return await self.app(scope,receive,send)
        path=scope.get("path","")
        protected=path.startswith(("/api/v1/","/v1/algorithm/"))
        async def guarded_send(message):
            if message["type"]=="http.response.start" and protected:
                message=dict(message)
                message["headers"]=[(k,v) for k,v in message.get("headers",[]) if k.lower()!=b"cache-control"]+[(b"cache-control",b"no-store")]
            if not exceeded: await send(message)
        async def reject(status,code,message):
            response=JSONResponse(status_code=status,content={"code":code,"message":message,"data":None},headers={"Cache-Control":"no-store"})
            await response(scope,receive,send)
        exceeded=False
        if not protected or scope.get("method")!="POST": return await self.app(scope,receive,guarded_send)
        upload=path=="/api/v1/data/upload"
        limit=self.upload_bytes+1024*1024 if upload else (2*1024*1024 if path=="/api/v1/data/access" else 64*1024)
        lengths=[v for k,v in scope.get("headers",[]) if k.lower()==b"content-length"]
        if lengths:
            try:
                if len(lengths)!=1 or not lengths[0].isdigit(): raise ValueError()
                if int(lengths[0])>limit: return await reject(413,"REQUEST_TOO_LARGE","request exceeds the interface size limit")
            except ValueError: return await reject(400,"INVALID_REQUEST","invalid Content-Length")
        if not upload:
            messages=[];raw=bytearray()
            while True:
                message=await receive()
                messages.append(message)
                if message["type"]=="http.disconnect": return
                raw.extend(message.get("body",b""))
                if len(raw)>limit: return await reject(413,"REQUEST_TOO_LARGE","request exceeds the interface size limit")
                if not message.get("more_body",False): break
            if raw:
                try: strict_json(raw)
                except (ValueError,TypeError,UnicodeError,RecursionError):
                    return await reject(400,"INVALID_REQUEST","request body is not valid unambiguous JSON")
            position=0
            async def replay():
                nonlocal position
                if position<len(messages):
                    message=messages[position];position+=1;return message
                return await receive()
            return await self.app(scope,replay,guarded_send)
        count=0
        async def bounded_receive():
            nonlocal count,exceeded
            message=await receive()
            count+=len(message.get("body",b""))
            if count>limit:
                exceeded=True
                raise BodyLimitExceeded("request body limit exceeded")
            return message
        try:
            await self.app(scope,bounded_receive,guarded_send)
        except Exception:
            if not exceeded: raise
        if exceeded:
            await reject(413,"REQUEST_TOO_LARGE","request exceeds the interface size limit")
