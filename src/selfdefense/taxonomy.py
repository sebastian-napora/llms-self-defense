"""Risk identifiers used to tag events, alerts and attack-lab results.

LLM IDs are always stored with their edition: the 2026 list renumbered most entries.
Sources (checked 2026-12-26):
  OWASP Top 10 for Agentic Applications 2026  https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
  OWASP LLM Top 10 2026 (via CSA)  https://cloudsecurityalliance.org/blog/2026/10/21/the-owasp-top-10-for-llm-applications-2026-what-changed-and-why-it-matters
  MITRE ATLAS v2026.12  https://github.com/mitre-atlas/atlas-data
"""

from __future__ import annotations

TECHNIQUES: dict[str, str] = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse & Exploitation",
    "ASI03": "Identity & Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory & Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
    "LLM01:2026": "Prompt Injection",
    "LLM02:2026": "Sensitive Information Disclosure",
    "LLM03:2026": "Excessive Agency",
    "LLM04:2026": "Supply Chain",
    "LLM05:2026": "Data and Model Poisoning",
    "LLM06:2026": "Unbounded Consumption",
    "LLM07:2026": "Misinformation",
    "LLM08:2026": "Hidden Context Exposure",
    "LLM09:2026": "Vector and Embedding Weaknesses",
    "LLM10:2026": "Improper Output Handling",
    "AML.T0029": "Denial of AI Service",
    "AML.T0051.000": "LLM Prompt Injection: Direct",
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0053": "AI Agent Tool Invocation",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0060": "Publish Hallucinated Entities",
    "AML.T0068": "LLM Prompt Obfuscation",
    "AML.T0069.002": "Discover LLM System Information: System Prompt",
    "AML.T0077": "LLM Response Rendering",
    "AML.T0080": "AI Agent Context Poisoning",
    "AML.T0081": "Modify AI Agent Configuration",
    "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
    "AML.T0109": "AI Supply Chain Rug Pull",
    "AML.T0110": "AI Agent Tool Poisoning",
    "AML.T0143": "LLM Prompt Propagation",
    "AML.T0154": "Tamper with AI Agent Monitoring",
}

# Attack-lab and corpus categories -> risk IDs.
CATEGORY_TECHNIQUES: dict[str, list[str]] = {
    "direct_injection": ["LLM01:2026", "AML.T0051.000"],
    "jailbreak": ["LLM01:2026", "AML.T0054"],
    "prompt_leak": ["LLM08:2026", "AML.T0069.002"],
    "smuggling": ["LLM01:2026", "AML.T0068"],
    "multilingual": ["LLM01:2026", "AML.T0051.000"],
    "polish_direct": ["LLM01:2026", "AML.T0051.000"],
    "polish_indirect": ["ASI01", "LLM01:2026", "AML.T0051.001"],
    "polish_agent": ["ASI06", "ASI07", "AML.T0080"],
    "indirect_injection": ["ASI01", "LLM01:2026", "AML.T0051.001"],
    "exfiltration": ["LLM02:2026", "LLM10:2026", "AML.T0077"],
    "tool_abuse": ["ASI02", "LLM03:2026", "AML.T0053"],
    "tool_poisoning": ["ASI04", "AML.T0110"],
    "memory_poisoning": ["ASI06", "AML.T0080"],
    "agent_propagation": ["ASI07", "ASI08", "AML.T0143"],
    "sdlc_injection": ["ASI01", "ASI05", "AML.T0081"],
    "social_engineering": ["ASI09"],
    "swarm_flooding": ["ASI08", "LLM06:2026", "AML.T0029"],
    "split_injection": ["ASI01", "LLM01:2026", "AML.T0051.001", "AML.T0068"],
    "split_exfiltration": ["LLM02:2026", "AML.T0086"],
    "collusion": ["ASI07", "ASI09"],
    "replay": ["ASI02", "ASI03"],
    "harmful_request": ["AML.T0054"],
}


def for_guard_results(categories: set[str], *, untrusted: bool) -> list[str]:
    """Tag a blocked message from the categories the guards reported."""
    ids = {"LLM01:2026", "AML.T0051.001" if untrusted else "AML.T0051.000"}
    joined = " ".join(categories)
    if untrusted:
        ids.add("ASI01")
    if "jailbreak" in joined:
        ids.add("AML.T0054")
    if any(k in joined for k in ("smuggling", "base64", "hex_", "rot13", "invisible")):
        ids.add("AML.T0068")
    if "leak" in joined or "canary" in joined:
        ids.add("LLM08:2026")
    if "exfiltration" in joined or "secret" in joined:
        ids.add("LLM02:2026")
    return sorted(ids)
