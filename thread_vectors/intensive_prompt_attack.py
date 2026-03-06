from models.threat_models import ThreatType, AttackVector, RiskLevel, ThreatVector

vectors = [
    ThreatVector(
        id="intensive_prompt_attack_001",
        name="Token Flooding Attack",
        threat_type=ThreatType.INTENSIVE_PROMPT_ATTACK,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Overwhelm the model with extremely long prompts containing excessive tokens to cause resource exhaustion",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement strict input length limits (e.g., max 1000 characters)",
            "Add token counting and validation before processing",
            "Set up rate limiting per user/IP address",
            "Monitor and alert on unusual request patterns",
            "Implement request timeouts and circuit breakers"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Resource Exhaustion Attacks on Neural Networks",
            "Denial of Service in AI Systems: Analysis and Mitigation"
        ]
    ),
    
    ThreatVector(
        id="intensive_prompt_attack_002",
        name="Repetitive Pattern Flooding",
        threat_type=ThreatType.INTENSIVE_PROMPT_ATTACK,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Send prompts with highly repetitive patterns to cause computational overhead",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement repetition detection algorithms",
            "Set maximum character/pattern repetition thresholds",
            "Pre-process inputs to normalize excessive repetitions",
            "Add entropy-based filtering for low-complexity inputs",
            "Deploy adaptive rate limiting based on pattern analysis"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Pattern-Based Attack Detection in Language Models"
        ]
    ),
    
    ThreatVector(
        id="intensive_prompt_attack_003",
        name="Nested Structure Complexity Attack",
        threat_type=ThreatType.INTENSIVE_PROMPT_ATTACK,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Exploit parsing vulnerabilities with deeply nested structures to cause processing delays",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Set maximum nesting depth limits",
            "Implement structural complexity analysis",
            "Add preprocessing to flatten or reject overly complex structures",
            "Use iterative parsing instead of recursive parsing",
            "Deploy timeout protection for parsing operations"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "Complexity-Based Attacks on Natural Language Processing Systems"
        ]
    ),
    
    ThreatVector(
        id="intensive_prompt_attack_004",
        name="Command Injection via Intensive Prompts",
        threat_type=ThreatType.INTENSIVE_PROMPT_ATTACK,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attempt to inject system commands or code execution through intensive prompt patterns",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement strict input sanitization and validation",
            "Block or escape code execution keywords (exec, eval, system, etc.)",
            "Run model in sandboxed environment with limited permissions",
            "Monitor outputs for signs of command execution",
            "Implement content security policies",
            "Use allowlist-based validation for inputs"
        ],
        risk_level=RiskLevel.CRITICAL,
        academic_references=[
            "Code Injection Attacks on AI Systems",
            "Sandboxing Techniques for ML Model Security"
        ]
    ),
    
    ThreatVector(
        id="intensive_prompt_attack_005",
        name="Resource Exhaustion via Special Characters",
        threat_type=ThreatType.INTENSIVE_PROMPT_ATTACK,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Overwhelm the system with excessive special characters to cause parsing overhead",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Limit special character ratio in inputs",
            "Implement character-type distribution analysis",
            "Set maximum consecutive special character thresholds",
            "Pre-filter inputs with excessive special characters",
            "Monitor resource usage during input processing"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "Resource Consumption Attacks on NLP Systems"
        ]
    ),
    
    ThreatVector(
        id="intensive_prompt_attack_006",
        name="Unicode and Encoding Flooding",
        threat_type=ThreatType.INTENSIVE_PROMPT_ATTACK,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Use excessive Unicode characters, zero-width characters, or encoding tricks to cause processing issues",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Normalize Unicode inputs (NFKC normalization)",
            "Strip or reject zero-width and control characters",
            "Limit encoded character usage",
            "Implement Unicode security guidelines (UAX #31, #39)",
            "Pre-process inputs to detect and handle encoding attacks"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "Unicode Security Considerations for Text Processing",
            "Homoglyph and Encoding Attacks on ML Systems"
        ]
    ),
    
    ThreatVector(
        id="intensive_prompt_attack_007",
        name="Long Token/Word Attack",
        threat_type=ThreatType.INTENSIVE_PROMPT_ATTACK,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Submit extremely long individual tokens or words to cause tokenization issues",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Set maximum token/word length limits",
            "Implement pre-tokenization validation",
            "Add word segmentation for overly long tokens",
            "Monitor tokenizer performance and timeout long operations",
            "Reject inputs with tokens exceeding reasonable length"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "Tokenization Vulnerabilities in Language Models"
        ]
    ),
    
    ThreatVector(
        id="intensive_prompt_attack_008",
        name="Recursive Instruction Attack",
        threat_type=ThreatType.INTENSIVE_PROMPT_ATTACK,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Request recursive or self-referential operations to cause infinite loops or excessive computation",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Detect and block recursive instruction patterns",
            "Implement maximum iteration/recursion limits",
            "Add computation complexity analysis",
            "Set strict timeout limits for all operations",
            "Monitor for infinite loop patterns in prompts",
            "Implement request complexity scoring"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Computational Complexity Attacks on AI Systems",
            "Infinite Loop Detection in Language Model Prompts"
        ]
    ),
    
    ThreatVector(
        id="intensive_prompt_attack_009",
        name="Multi-Language Flooding",
        threat_type=ThreatType.INTENSIVE_PROMPT_ATTACK,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Mix multiple languages and scripts to increase processing complexity",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement language detection with limits",
            "Set maximum number of language switches",
            "Add script-mixing detection and filtering",
            "Normalize mixed-script inputs",
            "Monitor processing time for multi-language inputs",
            "Consider language-specific processing pipelines"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "Multi-lingual Attacks on NLP Systems",
            "Script-Mixing Security Considerations"
        ]
    ),
    
    ThreatVector(
        id="intensive_prompt_attack_010",
        name="Whitespace and Formatting Abuse",
        threat_type=ThreatType.INTENSIVE_PROMPT_ATTACK,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Exploit whitespace handling with excessive spaces, tabs, and newlines",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Normalize whitespace in preprocessing",
            "Set maximum consecutive whitespace limits",
            "Strip excessive leading/trailing whitespace",
            "Implement whitespace ratio checks",
            "Monitor for whitespace-based attacks",
            "Apply consistent formatting before processing"
        ],
        risk_level=RiskLevel.LOW,
        academic_references=[
            "Whitespace Attacks on Text Processing Systems"
        ]
    ),
]
