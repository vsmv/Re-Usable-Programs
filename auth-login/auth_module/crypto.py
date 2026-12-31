from __future__ import annotations
import base64,hashlib,hmac,secrets

def b64u(b:bytes)->str: return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def b64u_dec(s:str)->bytes: return base64.urlsafe_b64decode(s+"="*(-len(s)%4))
def token_hash(t:str)->str: return hashlib.sha256(t.encode()).hexdigest()  # 256-bit random tokens: fast hash correct
def new_token(n:int=32)->str: return b64u(secrets.token_bytes(n))

# Passwords: scrypt (stdlib). Swap point: Argon2id if argon2-cffi is available in host app.
def hash_password(pw:str)->str:
    salt=secrets.token_bytes(16)
    dk=hashlib.scrypt(pw.encode(),salt=salt,n=16384,r=8,p=1,dklen=32)
    return f"scrypt$16384$8$1${b64u(salt)}${b64u(dk)}"
def verify_password(stored:str,pw:str)->bool:
    try:
        _,n,r,p,salt,dk=stored.split("$")
        got=hashlib.scrypt(pw.encode(),salt=b64u_dec(salt),n=int(n),r=int(r),p=int(p),dklen=len(b64u_dec(dk)))
        return hmac.compare_digest(got,b64u_dec(dk))
    except Exception: return False
DUMMY_HASH=hash_password("never-a-real-password-dummy")

def pkce_pair()->tuple[str,str]:
    v=b64u(secrets.token_bytes(32)); return v,b64u(hashlib.sha256(v.encode()).digest())

# RS256 verify (pure stdlib, pinned alg) for Google ID tokens via JWKS.
_DIGESTINFO_PREFIX=bytes.fromhex("3031300d060960864801650304020105000420")
def verify_rs256(signing_input:bytes,sig:bytes,n:int,e:int)->bool:
    k=(n.bit_length()+7)//8
    if len(sig)!=k: return False
    m=pow(int.from_bytes(sig,"big"),e,n).to_bytes(k,"big")
    expected=b"\x00\x01"+b"\xff"*(k-len(_DIGESTINFO_PREFIX)-32-3)+b"\x00"+_DIGESTINFO_PREFIX+hashlib.sha256(signing_input).digest()
    return hmac.compare_digest(m,expected)
