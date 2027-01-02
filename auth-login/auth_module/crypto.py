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


# ---- Local breached/common password screening (no external call).
# HIBP k-anonymity hook is OFF by default (external call needs an
# explicit owner stamp); only a 5-char SHA-1 prefix would leave.
HIBP_K_ANONYMITY_ENABLED = False
def hibp_breached(password, fetcher=None):
    if not HIBP_K_ANONYMITY_ENABLED or fetcher is None:
        return False
    digest = hashlib.sha1(str(password).encode()).hexdigest().upper()
    return digest[5:] in str(fetcher(digest[:5]) or "").upper()

_COMMON_CORES = {
    "password","passwd","passcode","letmein","welcome","admin",
    "administrator","changeme","iloveyou","monkey","dragon",
    "football","sunshine","princess","superman","shadow","master",
    "computer","internet","google","facebook","instagram","whatsapp",
    "guest","login","secret","default","root","qwerty","qwertyuiop",
    "asdfghjkl","zxcvbnm","1qaz2wsx","qazwsx","123456","12345678",
    "123456789","1234567890","0123456789","0987654321","111111",
    "000000","654321","123123","newpassword","mypassword",
    # Trustno1 variants: trustno covers trustno1/trustno123,
    # trustnol is leet-folded (trus7no1), trustnoone spelled out.
    "trustno","trustno1","trustnol","trustnoone",
}
_WALKS = ("qwertyuiop","asdfghjkl","zxcvbnm","1234567890",
          "0987654321","abcdefghij")
_LEET = str.maketrans({"@":"a","4":"a","8":"b","3":"e","6":"g",
                       "1":"l","!":"i","0":"o","$":"s","5":"s",
                       "7":"t","+":"t","2":"z"})
def password_denied(password, email=None, extra_terms=()):
    """Common/breached-style: denylist core (leet-normalised),
    keyboard walks, repeats/sequences, identity/business terms."""
    import re as _re
    if not isinstance(password, str):
        return True
    plain = _re.sub(r"[^a-z0-9]", "", password.strip().lower())
    norm = _re.sub(r"[^a-z0-9]", "",
                   password.strip().lower().translate(_LEET))
    if not plain:
        return True
    core = plain.rstrip("0123456789")
    # Audit bypasses: strip trailing digits/symbols BEFORE leet
    # (P@ssw0rd12345->password, Qw3rty12345->qwerty), reversed
    # cores (drowssap123). Exact-core only: guest-pass-123 allowed.
    stripped = _re.sub(r"[^a-z@!$]+$", "", password.strip().lower())
    leet_core = _re.sub(r"[^a-z0-9]", "", stripped.translate(_LEET))
    for form in (leet_core, leet_core[::-1], core, core[::-1],
                 norm.rstrip("0123456789"),
                 norm.rstrip("0123456789")[::-1]):
        if form in _COMMON_CORES:
            return True
    for form in (plain, norm, plain[::-1], norm[::-1]):
        if form in _COMMON_CORES:
            return True
        for common in _COMMON_CORES:
            if form.startswith(common) and (
                    len(form) - len(common) <= 4 or form == common * 2):
                return True
    # iloveyou2much -> iloveyoumuch (long cores only)
    nodigit = _re.sub(r"[0-9]", "", plain)
    for form in (nodigit, nodigit[::-1]):
        for common in _COMMON_CORES:
            if len(common) >= 7 and form.startswith(common) and \
                    len(form) - len(common) <= 4:
                return True
    for walk in _WALKS:
        if len(core) >= 6 and core in walk:
            return True
    if len(set(plain)) == 1:
        return True
    for cand in (plain, core):
        for unit in range(1, 5):
            pat = cand[:unit]
            if len(cand) >= unit * 3 and len(cand) % unit == 0 and \
                    (pat * (len(cand) // unit + 1)).startswith(cand):
                return True
    raw = _re.sub(r"\D", "", password)
    if raw == password.strip() and len(raw) >= 8:
        return True
    terms = [str(t).lower() for t in extra_terms if len(str(t)) >= 4]
    em = str(email or "").strip().lower()
    if "@" in em:
        local = _re.sub(r"[^a-z0-9]", "", em.split("@")[0])
        if len(local) >= 4:
            terms.append(local)
        full = _re.sub(r"[^a-z0-9]", "", em)
        if len(full) >= 6:
            terms.append(full)
    return any(t in norm or t in plain for t in terms)

# Authenticated encryption for recoverable secrets (TOTP) at rest:
# HMAC-SHA256 keystream + tag, stdlib only. enc:v1:nonce:ct:tag
def encrypt_secret(key, plaintext):
    k = hashlib.sha256(("totp-secret:" + key).encode()).digest()
    nonce = secrets.token_bytes(16)
    data = plaintext.encode(); stream = b""; counter = 0
    while len(stream) < len(data):
        stream += hmac.new(k, nonce + counter.to_bytes(4, "big"),
                           hashlib.sha256).digest(); counter += 1
    ct = bytes(a ^ b for a, b in zip(data, stream))
    tag = hmac.new(k, b"tag" + nonce + ct, hashlib.sha256).digest()
    return f"enc:v1:{b64u(nonce)}:{b64u(ct)}:{b64u(tag)}"
def decrypt_secret(key, token):
    try:
        _, _, n_s, c_s, t_s = token.split(":")
        nonce, ct, tag = b64u_dec(n_s), b64u_dec(c_s), b64u_dec(t_s)
    except Exception:
        return None
    k = hashlib.sha256(("totp-secret:" + key).encode()).digest()
    expect = hmac.new(k, b"tag" + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expect):
        return None
    stream = b""; counter = 0
    while len(stream) < len(ct):
        stream += hmac.new(k, nonce + counter.to_bytes(4, "big"),
                           hashlib.sha256).digest(); counter += 1
    return bytes(a ^ b for a, b in zip(ct, stream)).decode()
