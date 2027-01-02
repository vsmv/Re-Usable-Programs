from __future__ import annotations
import hmac,ipaddress,json
from http.cookies import SimpleCookie
from urllib.parse import parse_qs
from .service import AuthError,AuthService,MfaRequired
from .openapi import openapi_spec
from .ui import login_ui_spec

def make_wsgi_app(svc:AuthService):
    """Zero-dependency WSGI adapter. FastAPI/Flask hosts can call AuthService directly (see README)."""
    cfg=svc.cfg
    def _trusted(ip):
        for net in getattr(cfg,"trusted_proxies",()) or ():
            try:
                if ipaddress.ip_address(ip) in ipaddress.ip_network(net,strict=False):
                    return True
            except ValueError:
                if ip==str(net).strip(): return True
        return False
    def client_ip(environ):
        # F5: XFF left end is client-spoofable. Only from a trusted
        # peer, walk right-to-left skipping trusted proxies; first
        # untrusted hop is the client. All trusted -> leftmost.
        peer=environ.get("REMOTE_ADDR","")
        if not peer or not _trusted(peer):
            return peer
        chain=[x.strip() for x in
               environ.get("HTTP_X_FORWARDED_FOR","").split(",")
               if x.strip()]
        for hop in reversed(chain):
            try:
                ipaddress.ip_address(hop)
            except ValueError:
                return peer
            if not _trusted(hop):
                return hop
        return chain[0] if chain else peer
    def mfa_cookie(raw,max_age=300):
        c=f"mfa_pending={raw}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}"
        return c+("; Secure" if cfg.cookie_secure else "")
    def cookie(raw,max_age=None):
        c=f"{cfg.cookie_name}={raw}; Path=/; HttpOnly; SameSite=Lax"
        if cfg.cookie_secure: c+="; Secure"
        if max_age is not None: c+=f"; Max-Age={max_age}"
        return c
    def app(environ,start_response):
        method,path=environ.get("REQUEST_METHOD",""),environ.get("PATH_INFO","")
        try: length=int(environ.get("CONTENT_LENGTH") or 0)
        except (TypeError,ValueError):
            start_response("400 X",[("Content-Type","application/json")])
            return [json.dumps({"error":"Bad Content-Length."}).encode()]
        if length<0 or length>65536:
            start_response("400 X",[("Content-Type","application/json")])
            return [json.dumps({"error":"Request too large."}).encode()]
        try: body=environ["wsgi.input"].read(length) if length else b""
        except Exception:
            start_response("400 X",[("Content-Type","application/json")])
            return [json.dumps({"error":"Bad request body."}).encode()]
        try: data=json.loads(body or b"{}")
        except Exception:
            start_response("400 X",[("Content-Type","application/json")])
            return [json.dumps({"error":"Malformed JSON."}).encode()]
        if not isinstance(data,dict) or any(not isinstance(v,str) for v in data.values()):
            start_response("400 X",[("Content-Type","application/json")])
            return [json.dumps({"error":"JSON object with string fields required."}).encode()]
        # Query-key ALLOWLIST per route (not a denylist): credentials travel
        # by POST body only, never in the URL. Sole exemptions are the OIDC
        # start next-path and callback code/state, by protocol design.
        qs={k:v[0] for k,v in parse_qs(environ.get("QUERY_STRING","").replace(";","&"),keep_blank_values=True).items()}
        allowed_qs={"/auth/google/start":{"next"},
                    "/auth/google/callback":{"code","state","error","scope","authuser","prompt"}}.get(path,set())
        if any(k not in allowed_qs for k in qs):
            start_response("400 X",[("Content-Type","application/json")])
            return [json.dumps({"error":"Credentials must be sent by POST, never in the URL."}).encode()]
        cookies=SimpleCookie(environ.get("HTTP_COOKIE",""))
        raw=cookies[cfg.cookie_name].value if cfg.cookie_name in cookies else None
        def send(status,obj,extra=None):
            payload=json.dumps(obj).encode()
            start_response(f"{status} X",[("Content-Type","application/json"),("Content-Length",str(len(payload)))]+(extra or []))
            return [payload]
        def need_csrf():
            # Cookie-authenticated POSTs: Origin same-host (when
            # present) + double-submit CSRF header. Cookie is
            # HttpOnly + SameSite=Lax; no token in JSON for browser.
            origin=environ.get("HTTP_ORIGIN","")
            if origin and cfg.base_url and not origin.startswith(cfg.base_url.rstrip("/")):
                raise AuthError("Cross-origin request rejected.",403)
            if raw and svc.session_user(raw):
                if not hmac.compare_digest(environ.get("HTTP_X_CSRF_TOKEN",""),svc.csrf_for(raw)):
                    raise AuthError("CSRF check failed.",403)
        try:
            if method=="GET" and path=="/auth/openapi.json": return send(200,openapi_spec(cfg))
            if method=="GET" and path=="/auth/google/start":
                start_response("302 Found",[("Location",svc.google_start(qs.get("next","/")))]); return [b""]
            if method=="GET" and path=="/auth/google/callback":
                try:
                    raw_sess,nxt=svc.google_callback(qs.get("code",""),qs.get("state",""))
                except MfaRequired as e:
                    start_response("302 Found",[("Location","/#mfa"),("Set-Cookie",mfa_cookie(e.mfa_token))]); return [b""]
                start_response("302 Found",[("Location",nxt),("Set-Cookie",cookie(raw_sess,cfg.session_ttl))]); return [b""]
            if method=="GET" and path=="/auth/me":
                u=svc.session_user(raw)
                return send(200,{"user":svc.public_user(u),"account_actions":svc.account_actions(u),
                                 "csrf":svc.csrf_for(raw)} if u else {"user":None})
            if method=="GET" and path=="/auth/sessions":
                return send(200,{"items":svc.list_sessions(raw or "")})
            if method=="GET" and path=="/auth/ui-spec":
                return send(200,login_ui_spec(cfg))
            if method=="GET" and path==cfg.admin_entry_path:
                if not cfg.admin_login_enabled: return send(404,{"error":"not found"})
                return send(200,login_ui_spec(cfg))  # host renders; admin entry discoverable
            if method=="GET" and path=="/auth/google-recovery":
                return send(200,{"url":svc.google_recovery_url(),"note":"Official Google account recovery. This app never resets your Gmail password."})
            if method!="POST": return send(404,{"error":"not found"})
            if path=="/auth/register":
                msg=svc.register(data["email"],data["password"],data.get("name",""))
                return send(201,{"ok":True,"message":msg,"next":"verify_email_then_password_login"})  # no session until verified+password
            if path=="/auth/verify-email/request": return send(200,{"message":svc.request_email_verification(data["email"])})
            if path=="/auth/verify-email/verify":
                svc.verify_email_otp(data["email"],data["code"])
                return send(200,{"ok":True,"message":"Email verified. Sign in with your password."})  # OTP does not log in
            if path=="/auth/login":
                s=svc.login(data["email"],data["password"],totp_code=data.get("totp_code"),
                            ua=environ.get("HTTP_USER_AGENT",""),ip=client_ip(environ),
                            presented_raw=raw)
                return send(200,{"ok":True,"user":svc.public_user(svc.session_user(s)),"csrf":svc.csrf_for(s)},[("Set-Cookie",cookie(s,cfg.session_ttl))])
            if path=="/auth/gmail/request":
                return send(200,{"message":svc.request_gmail_otp(data["email"],data.get("name",""))})
            if path=="/auth/gmail/verify":
                s=svc.verify_gmail_otp(data["email"],data["code"],totp_code=data.get("totp_code"))
                return send(200,{"ok":True,"user":svc.public_user(svc.session_user(s)),"csrf":svc.csrf_for(s)},[("Set-Cookie",cookie(s,cfg.session_ttl))])
            if path=="/auth/admin/login":
                s=svc.admin_login(data["identifier"],data["password"],totp_code=data.get("totp_code"),
                                  ua=environ.get("HTTP_USER_AGENT",""),ip=client_ip(environ),
                                  presented_raw=raw)
                return send(200,{"ok":True,"user":svc.public_user(svc.session_user(s)),"csrf":svc.csrf_for(s)},[("Set-Cookie",cookie(s,cfg.session_ttl))])
            if path=="/auth/set-password":
                need_csrf(); svc.set_password(raw or "",data["new"],data.get("current","")); return send(200,{"ok":True})
            if path=="/auth/otp/request": return send(200,{"message":svc.request_otp(data["email"])})
            if path=="/auth/otp/verify":
                s=svc.verify_otp(data["email"],data["code"],totp_code=data.get("totp_code")); return send(200,{"ok":True,"csrf":svc.csrf_for(s)},[("Set-Cookie",cookie(s,cfg.session_ttl))])
            if path=="/auth/forgot": return send(200,{"message":svc.forgot_password(data["email"])})
            if path=="/auth/forgot/otp/request": return send(200,{"message":svc.request_reset_otp(data["email"])})
            if path=="/auth/forgot/otp/verify": return send(200,{"reset_token":svc.verify_reset_otp(data["email"],data["code"])})
            if path=="/auth/reset": svc.reset_password(data["token"],data["password"],totp_code=data.get("totp_code")); return send(200,{"ok":True})
            if path=="/auth/logout": need_csrf(); svc.logout(raw); return send(200,{"ok":True},[("Set-Cookie",cookie("",0))])
            if path=="/auth/sessions/revoke":
                need_csrf(); return send(200,svc.revoke_session(raw or "",data["session_id"]))
            if path=="/auth/sessions/revoke-others":
                need_csrf(); return send(200,svc.revoke_other_sessions(raw or ""))
            if path=="/auth/mfa/verify":
                mfa_raw=data.get("mfa_token") or (cookies["mfa_pending"].value if "mfa_pending" in cookies else "")
                s=svc.verify_mfa(mfa_raw,data.get("totp_code") or data.get("code",""),
                                 ua=environ.get("HTTP_USER_AGENT",""),ip=client_ip(environ))
                return send(200,{"ok":True,"user":svc.public_user(svc.session_user(s)),"csrf":svc.csrf_for(s)},
                            [("Set-Cookie",cookie(s,cfg.session_ttl)),("Set-Cookie",mfa_cookie("",0))])
            if path=="/auth/mfa/reauth/request":
                need_csrf(); return send(200,svc.request_totp_reauth_otp(raw or ""))
            if path=="/auth/mfa/enroll":
                # Client-supplied reauth flag ignored: explicit fields only.
                need_csrf(); return send(200,svc.totp_enroll(raw or "",current_password=data.get("current_password"),current_code=data.get("current_code"),otp_code=data.get("otp_code")))
            if path=="/auth/mfa/verify":
                need_csrf(); return send(200,svc.totp_verify(raw or "",data["code"]))
            if path=="/auth/mfa/disable":
                need_csrf(); return send(200,svc.totp_disable(raw or "",code=data.get("code"),current_password=data.get("current_password")))
            if path=="/auth/change-password":
                need_csrf(); svc.change_password(raw or "",data["current"],data["new"]); return send(200,{"ok":True})
            return send(404,{"error":"not found"})
        except MfaRequired as e:
            return send(401,{"error":str(e),"mfa_required":True},
                        [("Set-Cookie",mfa_cookie(e.mfa_token))])
        except AuthError as e: return send(e.status,{"error":str(e)})
        except KeyError as e: return send(400,{"error":f"missing field {e}"})
        except Exception: return send(500,{"error":"Internal error."})  # e.g. mailer down; no detail leak
    return app
