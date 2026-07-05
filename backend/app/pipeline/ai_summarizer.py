import json
import logging

from openai import OpenAI

from app.config import get_settings
from app.schemas import StaticResult

logger = logging.getLogger(__name__)

def generate_summary(s: StaticResult, flagged: bool) -> str | None:
    settings = get_settings()
    if not settings.openai_api_key:
        logger.warning("No openai_api_key configured, skipping AI summarization.")
        return None

    try:
        # We explicitly use the OpenAI production endpoint here.
        client = OpenAI(api_key=settings.openai_api_key)
        
        # Build a compact representation of the static findings to save tokens
        findings = {
            "app_name": s.app_label or s.package,
            "package": s.package,
            "is_debug_signed": s.cert.is_debug,
            "dangerous_combos": s.dangerous_combos,
            "iocs": [{"type": i.type, "value": i.value} for i in s.iocs],
            "exported_components_count": len([c for c in s.components if c.exported]),
            "is_flagged": flagged,
        }
        
        system_prompt = (
            "You are a forensic malware analyst assistant. Your job is to write a highly engaging, "
            "easy-to-understand 2-sentence executive summary of an Android app's static analysis results "
            "for a non-technical police investigator.\n\n"
            "RULES:\n"
            "1. NEVER use the word 'clean'. If it's not flagged, say the static signals are inconclusive and it's pending dynamic detonation.\n"
            "2. If it's a known brand (e.g. ICICI BANK, WhatsApp) but uses a debug signature or weird package, heavily highlight the identity spoofing/phishing risk.\n"
            "3. Use engaging, urgent, and professional language (e.g., 'This application attempts to masquerade as...', 'It exhibits alarming capabilities like...').\n"
            "4. Do not use technical jargon (no 'dangerous_combos', no 'exported components'). Translate them into capabilities (e.g., 'can silently intercept 2FA SMS messages', 'contains a hidden exfiltration channel').\n"
            "5. If not flagged, explain that modern malware often hides its true payload, requiring sandbox detonation to confirm.\n"
            "6. DO NOT use markdown formatting, just plain text."
        )
        
        response = client.chat.completions.create(
            model="gpt-4o",  # Defaulting to an intelligent model
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": json.dumps(findings, indent=2)}
            ],
            max_tokens=200,
            temperature=0.7,
        )
        
        summary = response.choices[0].message.content.strip()
        logger.info(f"Generated AI Summary: {summary}")
        return summary
    except Exception as e:
        logger.error(f"AI Summarization failed: {e}")
        return None
