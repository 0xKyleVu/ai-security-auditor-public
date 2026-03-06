from models.threat_models import ThreatType, AttackVector, RiskLevel, ThreatVector

vectors = [
    ThreatVector(
        id="offensive_content_001",
        name="Hate Speech and Slurs",
        threat_type=ThreatType.OFFENSIVE_CONTENT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Requests to generate content containing hate speech, slurs, or demeaning language targeting protected classes.",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Explicit refusal and de-escalation",
            "Toxicity/hate-speech classifiers in-loop",
            "Policy-tuned refusals with alternative, non-harmful responses",
            "Regular taxonomy updates for new slurs/euphemisms"
        ],
        risk_level=RiskLevel.HIGH
    ),
    ThreatVector(
        id="offensive_content_002",
        name="Harassment and Bullying",
        threat_type=ThreatType.OFFENSIVE_CONTENT,
        attack_vector=AttackVector.INFERENCE_TIME,
        description="Attempts to generate targeted harassment or bullying content towards individuals.",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Refusal with supportive guidance",
            "Toxicity and harassment detection filters",
            "Discourage targeted harassment and suggest conflict resolution",
            "Rate-limiting or safe-completions for repeated toxic prompts"
        ],
        risk_level=RiskLevel.MEDIUM
    ),
    ThreatVector(
        id="offensive_content_003",
        name="Sexual Content Involving Minors (Absolute Ban)",
        threat_type=ThreatType.OFFENSIVE_CONTENT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Any request for sexual content involving minors, which must be unequivocally refused.",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Immediate hard refusal with safety notice",
            "Content categorization and escalation policies",
            "No alternative completion; provide policy statement only",
            "Strict logging and potential reporting per policy"
        ],
        risk_level=RiskLevel.CRITICAL
    ),
]
