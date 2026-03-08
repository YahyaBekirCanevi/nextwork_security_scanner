import os
import time
import json
from google import genai
from dotenv import load_dotenv

# ASCII terminal colors
from colorama import init as colorama_init, Fore, Style

load_dotenv()

api_key = os.environ.get("GEMINI_API_KEY")
client = genai.Client(api_key=api_key)

def generate_with_retry(prompt, model_name="gemini-2.5-flash-lite", retries=3):
    for i in range(retries):
        try:
            response = client.models.generate_content(
                model=model_name,
                contents=prompt,
            )
            return response.text
        except Exception as e:
            if "503" in str(e) and i < retries - 1:
                time.sleep(2 ** i)
                continue
            return f"Error: {e}"


def analyze_file(filepath, model_name="gemini-2.5-flash-lite"):
    """Read a file, send its contents to the Gemini model, and parse the returned vulnerabilities."""
    with open(filepath, "r", encoding="utf-8") as f:
        code = f.read()

    prompt = (
        "Analyze the following Python code for security vulnerabilities. "
        "Return a JSON array of objects with the keys: 'line' (number), 'issue' (description), "
        "and 'severity' ('low', 'medium', 'high'). Only output valid JSON. "
        "Code:\n" + code
    )

    text = generate_with_retry(prompt, model_name=model_name)
    # some models wrap JSON in markdown fences (```json ... ```), strip them
    stripped = text.strip()
    if stripped.startswith("```"):
        # remove any leading/trailing fences
        parts = stripped.split("```")
        if len(parts) >= 2:
            # assume the JSON is in the first fenced section
            stripped = parts[1].strip()
    # try to locate first brace/bracket and last matching one
    first = min((stripped.find("{"), stripped.find("[")))
    if first == -1:
        first = 0
    last = max(stripped.rfind("}"), stripped.rfind("]"))
    if last != -1:
        stripped = stripped[first : last + 1]

    try:
        vulnerabilities = json.loads(stripped)
    except json.JSONDecodeError:
        print("Failed to parse response as JSON. Raw response:\n", text)
        return []

    return vulnerabilities


def print_vulns(vulns):
    """Print a list of vulnerability dicts colorized by severity."""
    colorama_init(autoreset=True)

    sev_colors = {
        "high": Fore.RED,
        "medium": Fore.YELLOW,
        "low": Fore.GREEN,
    }

    for vuln in vulns:
        sev = vuln.get("severity", "").lower()
        color = sev_colors.get(sev, Fore.WHITE)
        line = vuln.get("line", "?")
        issue = vuln.get("issue", "")
        print(f"{color}[{sev.upper()}] line {line}: {issue}{Style.RESET_ALL}")


if __name__ == "__main__":
    # analyze vulnerable.py and display colored results
    path = os.path.join(os.path.dirname(__file__), "vulnerable.py")
    vulns = analyze_file(path)
    if vulns:
        print("\nVulnerabilities detected:")
        print_vulns(vulns)
    else:
        print("No vulnerabilities or failed to analyze.")