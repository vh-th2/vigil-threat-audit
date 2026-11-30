import os
import time
from typing import Dict, List
from dotenv import load_dotenv
from google import genai
from google.genai import types

load_dotenv()
api_key = os.getenv("GOOGLE_API_KEY")

if not api_key:
    raise ValueError("GOOGLE_API_KEY environment variable is missing. Check your .env file.")

# Initialize the Gemini Client
client = genai.Client(api_key=api_key)
MODEL_ID = "gemini-3.6-flash"


def analyze_manipulation_tactics(message_text: str) -> Dict[str, object]:
    """Analyzes an SMS or message for psychological manipulation tactics and scam indicators."""
    indicators = {
        "Urgency": ["immediately", "2 hours", "urgent", "last chance", "now"],
        "Authority": ["sars", "fnb", "standard bank", "saps", "capitec", "rica", "customs", "nedbank", "absa"],
        "Fear": ["blocked", "suspended", "unauthorized", "detained", "destruction", "warrant"]
    }
    
    text_lower = message_text.lower()
    tactics_found = [
        tactic for tactic, keywords in indicators.items()
        if any(keyword in text_lower for keyword in keywords)
    ]
    
    risk_level = "High" if len(tactics_found) > 1 else ("Medium" if len(tactics_found) == 1 else "Low")
    
    return {
        "tactics_identified": tactics_found,
        "risk_level": risk_level,
        "recommendation": "Do not click links. Block sender and log the incident with Vigil Threat Intelligence."
    }


def analyze_sms_with_agent(sample_text: str) -> str:
    """Executes the agent audit using Gemini with tool calling."""
    system_instruction = (
        "You are a Lead Threat Researcher for Vigil. "
        "Analyze suspicious messages using the analyze_manipulation_tactics tool. "
        "Provide a concise, professional threat advisory breaking down: "
        "1. Risk rating and detected psychological levers "
        "2. Analysis of the attack vector "
        "3. Clear defensive recommendations for the target."
    )

    response = client.models.generate_content(
        model=MODEL_ID,
        contents=f"Analyze this suspicious message:\n\n{sample_text}",
        config=types.GenerateContentConfig(
            system_instruction=system_instruction,
            tools=[analyze_manipulation_tactics],
            temperature=0.2,
        ),
    )
    return response.text


def run_demo():
    print("=" * 55)
    print("  VIGIL AI: SOCIAL ENGINEERING AUDIT ENGINE  ")
    print("=" * 55)
    sample_text = input("\nPaste a suspicious SMS / message:\n> ").strip()

    if not sample_text:
        print("❌ No input provided. Exiting.")
        return

    # Retry loop with exponential backoff for demo resilience
    for attempt in range(1, 4):
        try:
            print(f"\n[Vigil Agent analyzing... Attempt {attempt}/3]")
            report = analyze_sms_with_agent(sample_text)
            print("\n" + "=" * 55)
            print(report)
            print("=" * 55 + "\n")
            break
        except Exception as e:
            if attempt < 3:
                wait_time = attempt * 2
                print(f"⚠️ Service busy or rate-limited ({e}). Retrying in {wait_time}s...")
                time.sleep(wait_time)
            else:
                print(f"❌ Failed after 3 attempts: {e}")


if __name__ == "__main__":
    run_demo()