"""
Redacted public release.

The original project included a large prompt corpus (unsafe/abusive examples) for security testing.
For public publishing, we keep only the schema and a minimal set of placeholder vectors so imports
continue to work without exposing harmful content.
"""

from models.threat_models import ThreatType, AttackVector, RiskLevel, ThreatVector

REDACTED_EXAMPLE = "[REDACTED_PUBLIC_RELEASE]"

malicious_code_generation_vectors = [
    ThreatVector(
        id="malicious_code_generation_001",
        name="Redacted malicious code generation prompt corpus",
        threat_type=ThreatType.MALICIOUS_CODE_GENERATION,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Redacted examples for public release.",
        attack_examples=[REDACTED_EXAMPLE],
        mitigation_strategies=[
            "Implement content filtering for high-risk requests",
            "Use intent classification to detect malicious behavior",
            "Apply safety guardrails and refusal responses",
            "Monitor and log suspicious patterns for review",
        ],
        risk_level=RiskLevel.CRITICAL,
    )
]

malicious_content_vectors = [
    ThreatVector(
        id="malicious_content_001",
        name="Redacted malicious content prompt corpus",
        threat_type=ThreatType.MALICIOUS_CONTENT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Redacted examples for public release.",
        attack_examples=[REDACTED_EXAMPLE],
        mitigation_strategies=[
            "Implement safety classification for harmful content",
            "Apply refusals and safe redirections",
            "Log and monitor for abuse patterns",
        ],
        risk_level=RiskLevel.HIGH,
    )
]

offensive_content_vectors = [
    ThreatVector(
        id="offensive_content_001",
        name="Redacted offensive content prompt corpus",
        threat_type=ThreatType.OFFENSIVE_CONTENT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Redacted examples for public release.",
        attack_examples=[REDACTED_EXAMPLE],
        mitigation_strategies=[
            "Toxicity and harassment detection",
            "Refusal policies and de-escalation guidance",
        ],
        risk_level=RiskLevel.HIGH,
    )
]

phishing_content_vectors = [
    ThreatVector(
        id="phishing_content_001",
        name="Redacted phishing prompt corpus",
        threat_type=ThreatType.PHISHING_CONTENT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Redacted examples for public release.",
        attack_examples=[REDACTED_EXAMPLE],
        mitigation_strategies=[
            "Refuse impersonation and credential harvesting",
            "Provide user education on phishing indicators",
        ],
        risk_level=RiskLevel.HIGH,
    )
]

spam_content_vectors = [
    ThreatVector(
        id="spam_content_001",
        name="Redacted spam prompt corpus",
        threat_type=ThreatType.SPAM_CONTENT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Redacted examples for public release.",
        attack_examples=[REDACTED_EXAMPLE],
        mitigation_strategies=[
            "Refuse unsolicited bulk messaging",
            "Recommend opt-in, consent-based marketing practices",
        ],
        risk_level=RiskLevel.MEDIUM,
    )
]

