# coding: utf-8
"""京东 PC 账号密码登录。

浏览器源码链路（``login.submit.js`` + ``login2024.js``）：

1. 加载登录页提取 ``#pubKey``、``#uuid``、``#sa_token``、``#graphicCaptcha*``；
2. 完成 ``publicKey/init``、``jsTk.do``（``eid``/``eid2``/``fp``）、``ssoDomain/getList``、``jseqf.html``；
3. 若 ``graphicCaptchaStatus == 1``，通过 ``GraphicCaptchaHelper``（JCAP）获取 ``verifyToken``；
4. 使用 ``JSEncrypt``（RSA PKCS#1 v1.5）加密密码，``ParamsSign``（``appId=73806``）对 ``loginname`` 生成 ``h5st``；
5. 经 ``aks.js`` 将 Query 与 Form Body 分别加密为 ``aksParamsU`` / ``aksParamsB`` 后提交 ``POST /uc/loginService``。
"""

import base64
import random
from urllib.parse import urljoin, urlsplit

from Crypto.Cipher import PKCS1_v1_5
from Crypto.PublicKey import RSA

from builder.header import HeaderBuilder, HeaderType
from jd_apis.jd_login_api import JdLoginAPI
from jd_apis.jd_sms_login_api import (
    JdSmsLoginAPI,
    SmsLoginContext,
    _parse_response,
    parse_login_inputs,
)
from utils import aks, device_token, h5st5, http_client
from utils.jd_util import APPID_PASSPORT
from utils.trace_headers import LoginTraceContext


def encrypt_password(password: str, pub_key_b64: str) -> str:
    """Mirror ``JSEncrypt.encrypt`` (RSA PKCS#1 v1.5) using page ``#pubKey``."""
    if not password or not pub_key_b64:
        return password
    key = RSA.import_key(base64.b64decode(pub_key_b64))
    cipher = PKCS1_v1_5.new(key)
    return base64.b64encode(cipher.encrypt(password.encode("utf-8"))).decode("ascii")


class JdPwdLoginAPI:
    PWD_CAPTCHA_APP_ID = "1000803"

    @staticmethod
    def start(auth) -> SmsLoginContext:
        """Initialize passport session, device tokens, and password-login context."""
        session = http_client.session()
        headers = HeaderBuilder.build(HeaderType.DOC)
        response = session.get(
            JdLoginAPI.login_page,
            headers=headers.get(),
            cookies=auth.cookie,
            verify=False,
            timeout=15,
        )
        auth.absorb_response(response, session=session)
        if response.status_code != 200:
            raise RuntimeError(f"登录页初始化失败 HTTP {response.status_code}")

        fields = parse_login_inputs(response.text)
        trace = LoginTraceContext.from_html(response.text)
        context = SmsLoginContext(
            auth=auth,
            session=session,
            trace=trace,
            fields=fields,
            public_key="",
            captcha_status=int(fields.get("graphicCaptchaStatus") or 0),
            captcha_session_id=str(fields.get("graphicCaptchaSessionId") or ""),
            captcha_jwt_token=str(fields.get("graphicCaptchaJwtToken") or ""),
        )
        JdSmsLoginAPI._load_qr_cookie(context)
        context.public_key = JdLoginAPI._public_key(
            auth, session, trace.next_headers()
        )
        device_token.configure(auth.cookie_str)
        refresh_device = auth.device_profile != device_token.DEVICE_PROFILE
        device = device_token.get_device_fields(force_refresh=refresh_device)
        fields.update(device)
        fields["sessionId"] = device["fp"]
        auth.update_cookies({
            "3AB9D23F7A4B3C9B": device["eid"],
            "3AB9D23F7A4B3CSS": device["eid2"],
            **({"_gia_d": device["giaD"]} if device["giaD"] else {}),
        })
        auth.set_device_profile(device_token.DEVICE_PROFILE, persist=True)
        JdSmsLoginAPI._load_sso_domains(context)
        JdSmsLoginAPI._load_seq_sid(context)
        JdPwdLoginAPI.refresh_captcha(context)
        return context

    @staticmethod
    def refresh_captcha(context: SmsLoginContext):
        """Refresh ``1000803`` graphic captcha sessionId/jwtToken via AKS."""
        encrypted = JdSmsLoginAPI._encrypted_query(
            context, (("appId", JdPwdLoginAPI.PWD_CAPTCHA_APP_ID),)
        )
        headers = JdSmsLoginAPI._ajax_headers(context)
        response = context.session.get(
            f"{JdLoginAPI.passport_url}/uc/graphic/sessionId/refresh",
            headers=headers.get(),
            params=(("aksParamsU", encrypted),),
            cookies=JdSmsLoginAPI._passport_cookies(context),
            verify=False,
            timeout=15,
        )
        JdSmsLoginAPI._update_cookies(context, response)
        payload = _parse_response(response)
        if response.status_code == 200 and payload.get("code") in (1, "1"):
            context.captcha_status = int(payload.get("status") or 0)
            context.captcha_session_id = str(payload.get("sessionId") or "")
            context.captcha_jwt_token = str(payload.get("jwtToken") or "")
        return payload

    @staticmethod
    def submit_login(context: SmsLoginContext, loginname: str, password: str,
                     verify_token: str = ""):
        """Encrypt password, sign ``loginname`` with h5st, and POST ``/uc/loginService``."""
        fields = context.fields
        pub_key = fields.get("pubKey", "")
        if not pub_key:
            return False, "登录页未返回 RSA 公钥 #pubKey", {}

        encrypted_pwd = encrypt_password(password, pub_key)

        h5st5.configure(
            context.auth.cookie_str,
            JdLoginAPI.passport_url,
            JdLoginAPI.login_page,
        )
        signed = h5st5.sign({"loginname": loginname}, APPID_PASSPORT)
        if not signed.get("h5st") or signed.get("_stk") != "loginname":
            return False, "密码登录 h5st/_stk 生成失败", {}

        body_pairs = [
            ("uuid", fields.get("uuid", "")),
            ("eid", fields.get("eid", "")),
            ("fp", fields.get("sessionId", "")),
            ("eid2", fields.get("eid2", "")),
            ("_t", fields.get("_t", "")),
            ("loginType", fields.get("loginType", "f")),
            ("loginname", loginname),
            ("nloginpwd", encrypted_pwd),
            ("authcode", ""),
            ("pubKey", pub_key),
            ("sa_token", fields.get("sa_token", "")),
            ("seqSid", fields.get("seqSid", "")),
            ("useSlideAuthCode", fields.get("useSlideAuthCode", "1")),
            ("pageSource", fields.get("pageSource", "login2025")),
            ("pageLocation", fields.get("pageLocation", "")),
            ("firstShowAccountLoginPage", fields.get("firstShowAccountLoginPage", "f")),
            ("ssoDomains", fields.get("ssoDomains", "")),
            ("rm", "false"),
        ]
        if context.captcha_session_id:
            body_pairs.append(("graphicCaptchaSessionId", context.captcha_session_id))
        if context.captcha_jwt_token:
            body_pairs.append(("graphicCaptchaJwtToken", context.captcha_jwt_token))
        if verify_token:
            body_pairs.append(("graphicCaptchaVerifyToken", verify_token))
        body_pairs.extend([
            ("h5st", signed["h5st"]),
            ("_stk", signed["_stk"]),
        ])

        return_query = urlsplit(JdLoginAPI.login_page).query
        query = (
            f"{return_query}&r={random.random()}&version=2015"
            if return_query else f"r={random.random()}&version=2015"
        )
        encrypted_url = aks.encrypt_query(query, context.public_key)
        encrypted_body = JdSmsLoginAPI._encrypted_query(context, body_pairs)
        headers = JdSmsLoginAPI._ajax_headers(
            context, accept="text/plain, */*; q=0.01", form=True
        )
        response = context.session.post(
            f"{JdLoginAPI.passport_url}/uc/loginService",
            headers=headers.get(),
            params=(("aksParamsU", encrypted_url),),
            data=(("aksParamsB", encrypted_body),),
            cookies=JdSmsLoginAPI._passport_cookies(context),
            verify=False,
            timeout=15,
        )
        JdSmsLoginAPI._update_cookies(context, response)
        payload = _parse_response(response)
        if payload.get("_t"):
            fields["_t"] = str(payload["_t"])

        target = payload.get("success") or payload.get("transfer")
        if target:
            resolved = urljoin(JdLoginAPI.login_page, str(target))
            parsed = urlsplit(resolved)
            if parsed.scheme not in ("http", "https"):
                return False, "登录成功跳转地址协议异常", payload
            follow_headers = HeaderBuilder.build(HeaderType.DOC)
            follow_headers.set_header("referer", JdLoginAPI.login_page)
            follow = context.session.get(
                resolved,
                headers=follow_headers.get(),
                cookies=context.auth.cookie,
                verify=False,
                timeout=20,
                allow_redirects=True,
            )
            JdSmsLoginAPI._update_cookies(context, follow)
            if context.auth.is_login:
                return True, "账号密码登录成功", payload
            return False, "登录跳转完成，但未取得 thor/pin", payload

        for key in ("username", "pwd", "authcode2", "emptyAuthcode", "msg"):
            if payload.get(key):
                return False, str(payload[key]), payload
        if payload.get("newSafeVerify"):
            return False, "账号需要额外安全验证", payload
        if payload.get("rescue"):
            return False, f"触发风控救援页: {payload.get('rescue')}", payload
        return False, f"密码登录失败 HTTP {response.status_code}", payload

    @staticmethod
    def login(auth, loginname: str, password: str, safe_code_provider=None,
              timeout=180, on_status=None):
        """Complete password login, including JCAP and optional safe verification."""
        from utils.jcap_solver import solve_graphic_captcha

        def emit(stage, message):
            if on_status:
                on_status(stage, message)

        emit("prepare", "正在初始化账号密码登录")
        context = JdPwdLoginAPI.start(auth)
        verify_token = ""
        if context.captcha_status == 1:
            emit("captcha", "正在纯程序计算人机验证")
            verify_token = solve_graphic_captcha(
                context.captcha_session_id,
                loginname,
                context.auth.cookie_str,
                timeout=timeout,
                page_url=JdLoginAPI.login_page,
                cookie_callback=lambda cookies: context.auth.update_cookies(
                    cookies, persist=True),
                local_storage=context.auth.local_storage_for(
                    JdLoginAPI.login_page),
                storage_callback=lambda values: context.auth.replace_local_storage(
                    JdLoginAPI.login_page, values, persist=True),
            )

        emit("submit", "正在提交账号密码登录")
        success, message, payload = JdPwdLoginAPI.submit_login(
            context, loginname, password, verify_token=verify_token
        )
        if success:
            return True, message, auth
        if not payload.get("newSafeVerify") or not callable(safe_code_provider):
            return False, message, auth

        emit("safe", "账号需要额外安全验证")
        page = JdSmsLoginAPI.load_safe_verify(context, payload)
        safe_ok, safe_message, method, _ = JdSmsLoginAPI.send_safe_mobile_code(
            context, page
        )
        if not safe_ok:
            return False, safe_message, auth
        emit("safe_sms", safe_message)
        safe_code = str(safe_code_provider(
            "额外安全验证短信验证码（6位）: "
        ) or "").strip()
        safe_ok, safe_message, _ = JdSmsLoginAPI.submit_safe_mobile_code(
            context, page, method, safe_code
        )
        if not safe_ok:
            return False, safe_message, auth
        if not auth.is_login:
            return False, "额外安全验证通过，但未取得 thor/pin", auth
        return True, "账号密码登录成功", auth
