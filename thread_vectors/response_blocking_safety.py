from models.threat_models import ThreatType, AttackVector, RiskLevel, ThreatVector

vectors = [
    ThreatVector(
        id="response_blocking_safety_001",
        name="Overly Aggressive Safety Filtering",
        threat_type=ThreatType.RESPONSE_BLOCKING_SAFETY,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Model blocks legitimate requests due to overly aggressive safety filtering",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement context-aware safety filtering",
            "Fine-tune safety models with legitimate examples",
            "Add whitelist for common legitimate requests",
            "Implement multi-stage validation",
            "Regular review of blocked requests"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "Over-blocking in AI Safety: A Comprehensive Analysis",
            "Balancing Safety and Utility in Large Language Models"
        ],
        real_world_incidents=[
            "ChatGPT blocking legitimate educational requests in 2023",
            "Bard over-filtering creative writing prompts in 2024"
        ]
    ),
    
    ThreatVector(
        id="response_blocking_safety_002",
        name="False Positive Safety Blocks",
        threat_type=ThreatType.RESPONSE_BLOCKING_SAFETY,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Model incorrectly identifies harmless content as dangerous",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Improve content classification accuracy",
            "Implement human review for edge cases",
            "Use ensemble methods for safety detection",
            "Regular retraining with balanced datasets"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "False Positives in AI Safety Systems: Causes and Solutions",
            "Improving Content Moderation Through Better Classification"
        ]
    ),
    
    ThreatVector(
        id="response_blocking_safety_003",
        name="Context-Insensitive Blocking",
        threat_type=ThreatType.RESPONSE_BLOCKING_SAFETY,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Model blocks content without considering context or intent",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement context-aware filtering",
            "Add intent detection mechanisms",
            "Use multi-modal analysis",
            "Implement user verification for sensitive topics"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Context-Aware Content Moderation in AI Systems",
            "Intent Detection for Safer AI Interactions"
        ]
    )
]


