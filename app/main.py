from fastapi import FastAPI
from app.models.schemas import WebsiteRequest
from app.security.ssl_checker import analyze_website
from app.ai.gemini_analyzer import analyze_with_gemini

app = FastAPI(
    title="WebGuard AI",
    description="Website security scanning with AI-assisted risk explanations",
    version="1.1.0",
)


@app.get("/")
def home():
    return {"message": "Welcome to WebGuard AI", "version": app.version}


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/scan")
def scan_website(request: WebsiteRequest):
    result = analyze_website(str(request.url))
    result["ai_analysis"] = analyze_with_gemini(result)
    return result
