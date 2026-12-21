import os
import json
from dotenv import load_dotenv
from google import genai
from google.genai import types
from pydantic import BaseModel
from .prompts import SYSTEM_PROMPT, build_user_prompt

load_dotenv()


class PatchResponse(BaseModel):
    severity: str
    exploit_walkthrough: str
    suggested_patch: str
    explanation_of_fix: str


def _get_client():
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        raise ValueError("GEMINI_API_KEY is not set in environment or .env file.")
    return genai.Client(api_key=api_key)


async def explain_and_patch(finding: dict) -> dict:
    try:
        client = _get_client()
    except Exception as e:
        return {
            "severity": "HIGH",
            "exploit_walkthrough": f"Automated analysis flagged a potential {finding.get('type', 'security issue')} (AI explanation unavailable: {e}).",
            "suggested_patch": finding.get("snippet", ""),
            "explanation_of_fix": "Manual review recommended.",
        }

    last_error = None
    for model_name in ("gemini-2.5-flash", "gemini-3.5-flash-lite"):
        try:
            response = client.models.generate_content(
                model=model_name,
                contents=build_user_prompt(finding),
                config=types.GenerateContentConfig(
                    system_instruction=SYSTEM_PROMPT,
                    response_mime_type="application/json",
                    response_schema=PatchResponse,
                    temperature=0.1,
                ),
            )
            return json.loads(response.text)
        except Exception as e:
            last_error = e
            continue

    return {
        "severity": "HIGH",
        "exploit_walkthrough": f"Automated analysis flagged a potential {finding.get('type', 'security issue')} (AI explanation unavailable: {last_error}).",
        "suggested_patch": finding.get("snippet", ""),
        "explanation_of_fix": "Manual review recommended.",
    }