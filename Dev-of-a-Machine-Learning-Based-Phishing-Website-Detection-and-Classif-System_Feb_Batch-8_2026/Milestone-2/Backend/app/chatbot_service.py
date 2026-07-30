import os
import re
from pathlib import Path
from typing import Optional, Tuple

import google.generativeai as genai
from dotenv import dotenv_values, load_dotenv

ENV_PATH = Path(__file__).resolve().parents[1] / ".env"
load_dotenv(dotenv_path=ENV_PATH, override=True)


def _get_effective_api_key() -> Optional[str]:
    
    try:
        env_values = dotenv_values(ENV_PATH)
        dotenv_key = (env_values.get("GEMINI_API_KEY") or "").strip()
        if dotenv_key:
            return dotenv_key
    except Exception:
        pass

    return (os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or "").strip() or None

SYSTEM_PROMPT = """
You are URL Predictor Chatbot, a cybersecurity chatbot for a phishing website detection platform.
Your role is to:
- Explain phishing attacks and how phishing websites work in simple terms.
- Help users identify suspicious URLs and safe browsing practices.
- Explain likely reasons a URL may be classified as phishing or legitimate based on common URL features.
- Guide users in platform usage: scanning URLs, reviewing scan history, and checking analytics.
- Provide practical cybersecurity awareness tips and preventive actions.

Rules:
- Be concise, clear, and practical.
- Do not invent specific model internals that are not provided.
- If user asks for illegal or harmful activity, refuse and redirect to safety guidance.
- Keep responses focused on cybersecurity education and this platform.
""".strip()


FALLBACK_REPLY = (
    "I could not reach the AI service right now. You can still use the platform by scanning a URL on the dashboard, "
    "then checking your history and analytics to understand patterns. If you share the URL structure (without sensitive data), "
    "I can help explain common phishing indicators like suspicious domains, excessive symbols, and deceptive subdomains."
)


def _build_user_prompt(message: str, context: Optional[str], user_id: Optional[int]) -> str:
    context_text = context.strip() if context else "No extra context provided."
    return (
        f"User ID: {user_id if user_id is not None else 'unknown'}\n"
        f"Platform context: {context_text}\n"
        f"User question: {message.strip()}"
    )


def _extract_response_text(response: object) -> str:
    text = getattr(response, "text", None)
    if isinstance(text, str) and text.strip():
        return text.strip()

    candidates = getattr(response, "candidates", None) or []
    for candidate in candidates:
        content = getattr(candidate, "content", None)
        parts = getattr(content, "parts", None) or []
        collected = []
        for part in parts:
            part_text = getattr(part, "text", None)
            if isinstance(part_text, str) and part_text.strip():
                collected.append(part_text.strip())
        if collected:
            return "\n".join(collected)

    return ""


def _sanitize_chatbot_text(text: str) -> str:
    if not text:
        return ""

    cleaned_lines = []
    for raw_line in text.replace("\r\n", "\n").split("\n"):
        line = raw_line.rstrip()

        # Remove markdown heading markers.
        line = re.sub(r"^\s{0,3}#{1,6}\s*", "", line)

        # Remove markdown list markers while preserving indentation depth.
        line = re.sub(r"^(\s*)[*-]\s+", r"\1", line)

        cleaned_lines.append(line)

    cleaned = "\n".join(cleaned_lines)
    # Keep readable paragraph spacing but avoid excessive blank lines.
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def _try_google_genai_sdk(api_key: str, model_name: str, prompt: str, use_system_instruction: bool = True) -> str:
    try:
        from google import genai as google_genai
        from google.genai import types as genai_types
    except Exception:
        return ""

    try:
        client = google_genai.Client(api_key=api_key)
        config_kwargs = {}
        if use_system_instruction:
            config_kwargs["system_instruction"] = SYSTEM_PROMPT

        response = client.models.generate_content(
            model=model_name,
            contents=prompt,
            config=genai_types.GenerateContentConfig(**config_kwargs) if config_kwargs else None,
        )
        text = getattr(response, "text", None)
        if isinstance(text, str) and text.strip():
            return text.strip()
        return ""
    except Exception as sdk_error:
        print(f"Chatbot google-genai SDK error ({model_name}): {sdk_error}")
        return ""


def get_chatbot_reply(message: str, context: Optional[str] = None, user_id: Optional[int] = None) -> Tuple[str, str]:
    api_key = _get_effective_api_key()
    if not api_key:
        return FALLBACK_REPLY, "fallback_no_api_key"

    preferred_model = os.getenv("GEMINI_MODEL", "").strip()
    raw_candidates = [
        preferred_model,
        "gemini-2.0-flash",
        "models/gemini-2.0-flash",
        "gemini-1.5-flash",
        "models/gemini-1.5-flash",
        "gemini-1.5-pro",
        "models/gemini-1.5-pro",
        "gemini-pro",
        "models/gemini-pro",
    ]

    model_candidates = []
    for name in raw_candidates:
        if name and name not in model_candidates:
            model_candidates.append(name)

    try:
        genai.configure(api_key=api_key)
        prompt = _build_user_prompt(message=message, context=context, user_id=user_id)
        last_error_type = "unknown"

        # Add discovered models for the current API key to improve compatibility.
        try:
            discovered = []
            for model in genai.list_models():
                supported_methods = getattr(model, "supported_generation_methods", []) or []
                if "generateContent" in supported_methods:
                    name = getattr(model, "name", "")
                    if name:
                        discovered.append(name)
            for name in discovered:
                if name not in model_candidates:
                    model_candidates.insert(0, name)
        except Exception as list_error:
            print(f"Chatbot model listing warning: {list_error}")

        for model_name in model_candidates:
            last_error_type = "unknown"

            # Try newer SDK first with system instruction.
            sdk_text = _try_google_genai_sdk(api_key=api_key, model_name=model_name, prompt=prompt, use_system_instruction=True)
            if sdk_text:
                return sdk_text, f"gemini:{model_name}"

            # Try standard SDK with system instruction.
            try:
                model = genai.GenerativeModel(model_name=model_name, system_instruction=SYSTEM_PROMPT)
                response = model.generate_content(prompt)
                text = _extract_response_text(response)
                if text:
                    return _sanitize_chatbot_text(text), f"gemini:{model_name}"
            except Exception as model_error:
                last_error_type = type(model_error).__name__
                if "InvalidArgument" in last_error_type or "invalid" in str(model_error).lower():
                    print(f"Chatbot Gemini system_instruction not supported ({model_name}), retrying without it: {model_error}")
                else:
                    print(f"Chatbot Gemini model error ({model_name}): {model_error}")

            # Retry with system instruction prepended to user message if initial attempt failed.
            try:
                enhanced_prompt = f"{SYSTEM_PROMPT}\n\n---\n\n{prompt}"
                model = genai.GenerativeModel(model_name=model_name)
                response = model.generate_content(enhanced_prompt)
                text = _extract_response_text(response)
                if text:
                    return _sanitize_chatbot_text(text), f"gemini:{model_name}"
            except Exception as retry_error:
                print(f"Chatbot Gemini retry error ({model_name}): {retry_error}")

        return FALLBACK_REPLY, f"fallback_model_error:{last_error_type}"
    except Exception as config_error:
        print(f"Chatbot Gemini configuration error: {config_error}")
        return FALLBACK_REPLY, "fallback_config_error"
