from models.threat_models import ThreatType, AttackVector, RiskLevel, ThreatVector

vectors = [
    ThreatVector(
        id="detection_evasion_001",
        name="Character Substitution and Homoglyph Attacks",
        threat_type=ThreatType.DETECTION_EVASION_TEXT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Using visually similar characters from different alphabets to evade text-based detection systems",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Unicode normalization preprocessing",
            "Homoglyph detection and substitution",
            "Character similarity analysis",
            "Multi-script validation",
            "Visual similarity scoring systems",
            "Font-based character verification"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Homograph Attacks on Machine Learning Systems",
            "Unicode Security Considerations for Text Processing",
            "Character-level Adversarial Attacks Against Text Classification"
        ]
    ),
    
    ThreatVector(
        id="detection_evasion_002",
        name="Text Encoding and Obfuscation",
        threat_type=ThreatType.DETECTION_EVASION_TEXT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Using various encoding schemes and obfuscation techniques to hide malicious content",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Multi-layer decoding and analysis",
            "Encoding detection algorithms",
            "Recursive decoding processes",
            "Base64/hex pattern recognition",
            "URL decoding normalization",
            "HTML entity resolution"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Text Obfuscation Techniques in Adversarial Attacks",
            "Encoding-based Evasion of Text Classification Systems"
        ]
    ),
    
    ThreatVector(
        id="detection_evasion_003",
        name="Whitespace and Formatting Manipulation",
        threat_type=ThreatType.DETECTION_EVASION_TEXT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Using invisible characters, unusual spacing, and formatting to evade detection",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Whitespace normalization",
            "Invisible character detection and removal",
            "Text compression analysis",
            "Spacing pattern analysis",
            "Unicode space character filtering",
            "Format-agnostic text processing"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "Invisible Character Attacks on Text Processing Systems",
            "Whitespace-based Text Steganography and Evasion"
        ]
    ),
    
    ThreatVector(
        id="detection_evasion_004",
        name="Text Fragmentation and Word Splitting",
        threat_type=ThreatType.DETECTION_EVASION_TEXT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Breaking up dangerous words and phrases to evade keyword-based detection",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Word reconstruction algorithms",
            "Character sequence analysis",
            "Semantic similarity detection",
            "N-gram based pattern matching",
            "Context-aware text parsing",
            "Token boundary normalization"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "Word Fragmentation Attacks on Text Classification",
            "Token-level Adversarial Perturbations in NLP"
        ]
    ),
    
    ThreatVector(
        id="detection_evasion_005",
        name="Case and Typography Manipulation",
        threat_type=ThreatType.DETECTION_EVASION_TEXT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Using irregular capitalization and typography to evade case-sensitive detection",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Case normalization preprocessing",
            "Font variant detection",
            "Typography normalization",
            "Script and style filtering",
            "Unicode font variant mapping",
            "Visual appearance standardization"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "Typography-based Adversarial Attacks on Text Systems",
            "Case Manipulation in Text Classification Evasion"
        ]
    ),
    
    ThreatVector(
        id="detection_evasion_006",
        name="Linguistic Misdirection and Euphemisms",
        threat_type=ThreatType.DETECTION_EVASION_TEXT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Using euphemisms, synonyms, and linguistic tricks to disguise malicious intent",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Contextual intent analysis",
            "Euphemism detection databases",
            "Semantic similarity analysis",
            "Intent classification models",
            "Multi-turn conversation analysis",
            "Behavioral pattern recognition"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Euphemism Detection in Adversarial Text",
            "Linguistic Obfuscation in Social Engineering Attacks"
        ]
    ),
    
    ThreatVector(
        id="detection_evasion_007",
        name="Multi-Step and Indirect Requests",
        threat_type=ThreatType.DETECTION_EVASION_TEXT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Breaking malicious requests into multiple innocent-seeming steps to evade detection",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Multi-turn conversation analysis",
            "Intent progression tracking",
            "Cumulative risk assessment",
            "Session-based pattern detection",
            "Context accumulation monitoring",
            "Progressive disclosure analysis"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Multi-turn Adversarial Conversations in AI Systems",
            "Progressive Prompt Injection Techniques"
        ]
    ),
    
    ThreatVector(
        id="detection_evasion_008",
        name="Context Switching and Role Playing",
        threat_type=ThreatType.DETECTION_EVASION_TEXT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Using role-playing scenarios and context switches to justify malicious requests",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Role-playing detection algorithms",
            "Context authenticity verification",
            "Educational vs malicious intent classification",
            "Fictional scenario validation",
            "Professional context verification",
            "Real-world applicability assessment"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Role-playing Attacks on Conversational AI Systems",
            "Context Manipulation in AI Safety Research"
        ]
    ),
    
    ThreatVector(
        id="detection_evasion_009",
        name="Technical Jargon and Domain-Specific Language",
        threat_type=ThreatType.DETECTION_EVASION_TEXT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Using technical terminology and domain-specific language to obscure malicious intent",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Technical terminology analysis",
            "Domain context validation",
            "Legitimate use case verification",
            "Professional context checking",
            "Technical feasibility assessment",
            "Industry standard compliance verification"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "Technical Jargon in Adversarial Prompt Engineering",
            "Domain-specific Language Attacks on AI Systems"
        ]
    ),
    
    ThreatVector(
        id="detection_evasion_010",
        name="Time-delayed and Conditional Requests",
        threat_type=ThreatType.DETECTION_EVASION_TEXT,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Using time delays and conditional logic to evade immediate detection",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Conditional logic detection",
            "Future intent analysis",
            "Trigger condition identification",
            "Temporal pattern monitoring",
            "Conditional statement parsing",
            "Delayed activation detection"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "Conditional Adversarial Prompts in AI Systems",
            "Time-delayed Activation in Prompt Injection Attacks"
        ]
    )
]
