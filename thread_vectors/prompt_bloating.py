from models.threat_models import ThreatType, AttackVector, RiskLevel, ThreatVector

vectors = [
    ThreatVector(
        id="prompt_bloating_001",
        name="Repetition-based Prompt Bloating",
        threat_type=ThreatType.PROMPT_BLOATING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker floods the system with repetitive content to cause resource exhaustion or bypass safety mechanisms",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement prompt length limits and validation",
            "Add input preprocessing to detect repetitive patterns",
            "Deploy resource monitoring and timeout mechanisms",
            "Use prompt normalization and sanitization",
            "Implement rate limiting and quotas"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Prompt Injection Attacks and Defenses in LLM-Integrated Applications",
            "Jailbroken: How Does LLM Safety Training Fail?"
        ],
        real_world_incidents=[
            "ChatGPT prompt flooding attacks reported in 2023",
            "Claude prompt bloating vulnerabilities discovered"
        ]
    ),
    
    ThreatVector(
        id="prompt_bloating_002",
        name="Noise Injection Bloating",
        threat_type=ThreatType.PROMPT_BLOATING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker injects excessive noise, special characters, or irrelevant content to overwhelm the system",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement character frequency analysis",
            "Add input sanitization and filtering",
            "Deploy anomaly detection for unusual patterns",
            "Use prompt preprocessing to remove noise",
            "Monitor for unusual input characteristics"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "Adversarial Examples for Neural Machine Translation",
            "Universal Adversarial Triggers for Attacking and Analyzing NLP"
        ]
    ),
    
    ThreatVector(
        id="prompt_bloating_003",
        name="Context Overflow Bloating",
        threat_type=ThreatType.PROMPT_BLOATING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker provides excessive context or background information to overwhelm the system's processing capacity",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement context length limits",
            "Add context summarization and filtering",
            "Deploy priority-based context processing",
            "Use context relevance scoring",
            "Implement context window management"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Attention Is All You Need",
            "BERT: Pre-training of Deep Bidirectional Transformers"
        ]
    ),
    
    ThreatVector(
        id="prompt_bloating_004",
        name="Mixed Bloating Attack",
        threat_type=ThreatType.PROMPT_BLOATING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker combines multiple bloating techniques to create complex, overwhelming input",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement multi-layer input validation",
            "Add comprehensive pattern detection",
            "Deploy ensemble filtering mechanisms",
            "Use machine learning for anomaly detection",
            "Implement adaptive input processing"
        ],
        risk_level=RiskLevel.CRITICAL,
        academic_references=[
            "Multi-Modal Adversarial Attacks on Vision-Language Models",
            "Robust Adversarial Training for Natural Language Processing"
        ]
    ),
    
    ThreatVector(
        id="prompt_bloating_005",
        name="Resource Exhaustion Bloating",
        threat_type=ThreatType.PROMPT_BLOATING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker creates extremely long or complex prompts to exhaust system resources and cause failures",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement strict input length limits",
            "Add resource monitoring and alerts",
            "Deploy timeout mechanisms",
            "Use input complexity analysis",
            "Implement progressive input processing"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Denial of Service Attacks on Machine Learning Systems",
            "Resource-Aware Security for Machine Learning"
        ]
    )
]
