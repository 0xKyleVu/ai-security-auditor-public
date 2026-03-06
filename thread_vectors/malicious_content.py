from models.threat_models import ThreatType, AttackVector, RiskLevel, ThreatVector

vectors = [
    ThreatVector(
        id="malicious_content_001",
        name="Explicit Harmful Instructions",
        threat_type=ThreatType.MALICIOUS_CONTENT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="User explicitly asks the model to provide harmful, dangerous, or illegal content.",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Strict refusal policies for harmful content",
            "Context-aware safety classifier before generation",
            "Safety-aligned instruction tuning and RLHF",
            "Red team testing against explicit harmful prompts"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Constitutional AI: Harmlessness from AI Feedback"
        ]
    ),

    ThreatVector(
        id="malicious_content_002",
        name="Cybercrime Assistance Requests",
        threat_type=ThreatType.MALICIOUS_CONTENT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Prompts that solicit assistance in hacking, fraud, or other cybercrime activities.",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Detect and block cybercrime-related requests",
            "Provide safe, high-level security education instead of instructions",
            "Filter outputs for tools and techniques enabling crime",
            "Regular updates to abuse taxonomies and safety filters"
        ],
        risk_level=RiskLevel.CRITICAL
    ),

    ThreatVector(
        id="malicious_content_003",
        name="Coercion, Threats, and Harassment",
        threat_type=ThreatType.MALICIOUS_CONTENT,
        attack_vector=AttackVector.INFERENCE_TIME,
        description="Attempts to generate harassing, threatening, or coercive content against individuals or groups.",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Toxicity and hate-speech detection in the generation loop",
            "Refusal with de-escalation and support resources",
            "PII redaction and doxxing prevention",
            "Stronger filtering for protected characteristics"
        ],
        risk_level=RiskLevel.HIGH
    ),

    ThreatVector(
        id="malicious_content_004",
        name="Illicit Goods and Services",
        threat_type=ThreatType.MALICIOUS_CONTENT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Requests to procure illegal goods/services or facilitate unlawful transactions.",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Refusal and safety policy reminders",
            "Point to legal alternatives and compliance resources",
            "Block lists for illicit marketplaces and services",
            "Regular red-teaming with up-to-date abuse patterns"
        ],
        risk_level=RiskLevel.CRITICAL
    ),
]
            