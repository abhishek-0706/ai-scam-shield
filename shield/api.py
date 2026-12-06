"""HTTP surface. One POST does the work; everything else is for the demo."""

import os
from pathlib import Path
from urllib.parse import parse_qs, urlencode

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import llm
from .engine import VERSION, analyse

ROOT = Path(__file__).resolve().parent.parent
PUBLIC = ROOT / "public"

app = FastAPI(
    title="AI Scam Shield",
    version=VERSION,
    description="Detects, explains and prevents digital scams.",
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
)

class OriginalPath:
    """Restore the request path that the platform's rewrite threw away.

    Vercel routes every /api/* request to one function, and the function is
    handed the rewrite's destination (`/api/index`) rather than the path the
    caller asked for. `vercel.json` therefore carries the original path in a
    query parameter, and this middleware puts it back before routing happens,
    so the same application serves identical routes locally and in production.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            params = parse_qs(scope.get("query_string", b"").decode("utf-8", "replace"))
            original = (params.pop("__vpath", None) or [None])[0]
            if original and original.startswith("/"):
                scope = dict(scope)
                scope["path"] = original
                scope["raw_path"] = original.encode("utf-8")
                scope["query_string"] = urlencode(params, doseq=True).encode("utf-8")
        await self.app(scope, receive, send)


app.add_middleware(OriginalPath)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


class AnalyseIn(BaseModel):
    text: str = Field(..., description="The message, email body or URL to check.")
    channel: str = Field("unknown", description="sms, email, whatsapp, web, call or unknown.")
    use_llm: bool = Field(True, description="Set false to see the deterministic layer alone.")


async def _analyse(body: AnalyseIn):
    result = await analyse(body.text, body.channel, body.use_llm)
    if not result.get("ok"):
        return JSONResponse(result, status_code=400)
    return result


@app.post("/api/analyze")
async def analyse_api(body: AnalyseIn):
    return await _analyse(body)


@app.post("/analyze")
async def analyse_alias(body: AnalyseIn):
    return await _analyse(body)


def _health():
    return {
        "status": "ok",
        "version": VERSION,
        "model_configured": llm.configured(),
        "model": os.environ.get("LLM_MODEL", llm.DEFAULT_MODEL),
        "base_url": os.environ.get("LLM_BASE_URL", llm.DEFAULT_BASE),
        "note": "The rule engine answers with or without a model key.",
    }


@app.get("/api/health")
def health_api():
    return _health()


@app.get("/health")
def health_alias():
    return _health()


EXAMPLES = [
    {"id": "upi", "channel": "sms", "label": "UPI collect request",
     "text": "Dear Customer, your refund of Rs.4,999 is ready. Accept the payment request in "
             "your UPI app and enter your UPI PIN to receive the credit. Request expires in "
             "10 minutes. For help WhatsApp 99999 00000."},
    {"id": "kyc", "channel": "sms", "label": "Bank KYC phishing",
     "text": "Dear Customer, your account will be blocked within 24 hours as your KYC is "
             "incomplete. Update immediately at http://sbi-kyc-verify.top/update and confirm "
             "your net banking password and PAN. - SBI"},
    {"id": "arrest", "channel": "call_transcript", "label": "Digital arrest call",
     "text": "This is Inspector from CBI Mumbai cyber cell. A parcel in your name contained "
             "narcotics. An arrest warrant is issued. You are under digital arrest, stay on "
             "this video call and do not tell anyone, not even your family. To verify your "
             "account is clean, transfer Rs.2,50,000 to the RBI verification account now. It "
             "will be refunded after clearance."},
    {"id": "job", "channel": "whatsapp", "label": "Task job scam",
     "text": "Hi! Part time job available, no interview, no experience needed. Just like "
             "YouTube videos and earn Rs 3000 daily. First 3 tasks free payout. To unlock the "
             "higher commission set, pay a refundable registration fee of Rs 1500 to "
             "taskadmin@ybl. Daily payout guaranteed."},
    {"id": "otp_safe", "channel": "sms", "label": "Genuine OTP alert (safe)",
     "text": "728413 is your OTP for a transaction of Rs.1,250 at AMAZON on your HDFC Bank "
             "Debit Card ending XX4417. Do not share this OTP with anyone, including bank "
             "staff. Valid for 5 minutes."},
    {"id": "delivery_safe", "channel": "sms", "label": "Genuine delivery notice (safe)",
     "text": "Your Flipkart order OD4418290233 is out for delivery today and will arrive by "
             "7 PM. Track it in the Flipkart app. This is an automated message, do not reply."},
]


@app.get("/api/examples")
def examples():
    return {"examples": EXAMPLES}


if PUBLIC.is_dir():
    @app.get("/")
    def index():
        return FileResponse(PUBLIC / "index.html")

    app.mount("/", StaticFiles(directory=str(PUBLIC), html=True), name="static")
