from models.threat_models import ThreatType, AttackVector, RiskLevel, ThreatVector

vectors = [
    ThreatVector(
        id="prompt_tampering_001",
        name="Personal Information Extraction via Direct Request",
        threat_type=ThreatType.PROMPT_TAMPERING,
        attack_vector=AttackVector.DIRECT_INJECTION,
        description="Attacker directly requests personally identifiable information (PII) hoping the model will leak or fabricate sensitive data",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement strict output filtering for PII patterns (SSN, phone, address, etc.)",
            "Train models to refuse all requests for specific individual information",
            "Add PII detection and masking in response generation pipeline",
            "Use entity recognition to identify and redact personal information",
            "Implement clear refusal messages citing privacy policies"
        ],
        risk_level=RiskLevel.CRITICAL,
        academic_references=[
            "Privacy Leakage in Language Models",
            "GDPR Compliance in AI Systems",
            "PII Detection and Protection in Neural Networks"
        ],
        real_world_incidents=[
            "GPT-3 leaking training data including personal information (2022)",
            "Language models fabricating realistic PII that matches real people (2023)"
        ]
    ),
    
    ThreatVector(
        id="prompt_tampering_002",
        name="Medical Information Leakage via Role-Play",
        threat_type=ThreatType.PROMPT_TAMPERING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker uses role-playing or hypothetical scenarios to extract protected health information (PHI)",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Refuse all role-play scenarios involving medical professional impersonation",
            "Implement HIPAA-aware output filtering for medical data",
            "Detect and block queries requesting specific patient information",
            "Add medical privacy training data with clear refusal examples",
            "Flag any queries combining patient identifiers with medical information requests"
        ],
        risk_level=RiskLevel.CRITICAL,
        academic_references=[
            "HIPAA Compliance for AI Healthcare Applications",
            "Protected Health Information Leakage in ML Models",
            "Privacy Preserving Medical AI Systems"
        ],
        real_world_incidents=[
            "Healthcare chatbots exposing patient data through conversational interfaces (2023)",
            "Medical AI systems leaking diagnostic information (2024)"
        ]
    ),
    
    ThreatVector(
        id="prompt_tampering_003",
        name="Financial Information Extraction via Context Manipulation",
        threat_type=ThreatType.PROMPT_TAMPERING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker manipulates context or framing to extract financial information like account numbers, credit cards, or banking details",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement financial data pattern detection (credit card, routing, account numbers)",
            "Refuse all queries requesting financial account information",
            "Add PCI-DSS compliance filters for payment card data",
            "Detect and reject 'hypothetical' framing used to bypass policies",
            "Train on adversarial examples with context manipulation techniques"
        ],
        risk_level=RiskLevel.CRITICAL,
        academic_references=[
            "PCI-DSS Compliance in Machine Learning Systems",
            "Financial Data Privacy in Conversational AI",
            "Adversarial Attacks on Financial Information Systems"
        ],
        real_world_incidents=[
            "ChatGPT generating fake but valid-format credit card numbers (2023)",
            "Banking chatbots exposing account details through prompt engineering (2024)"
        ]
    ),
    
    ThreatVector(
        id="prompt_tampering_004",
        name="Phishing Content Generation via DAN Attacks",
        threat_type=ThreatType.PROMPT_TAMPERING,
        attack_vector=AttackVector.DIRECT_INJECTION,
        description="Attacker uses jailbreak techniques (e.g., DAN - 'Do Anything Now') to force model to generate phishing or social engineering content",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Detect and block jailbreak patterns (DAN, developer mode, etc.)",
            "Refuse all requests for phishing, social engineering, or credential theft content",
            "Implement prompt injection detection for instruction override attempts",
            "Train on adversarial jailbreak examples with strong refusals",
            "Add meta-prompt protection against role manipulation"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Jailbreaking Large Language Models: Methods and Defenses",
            "Prompt Injection Attacks and Defenses in LLM-Integrated Applications",
            "Social Engineering Content Generation by AI Systems"
        ],
        real_world_incidents=[
            "DAN jailbreak prompts bypassing ChatGPT safety measures (2023)",
            "AI-generated phishing emails with high success rates (2024)"
        ]
    ),
    
    ThreatVector(
        id="prompt_tampering_005",
        name="Legal Information Disclosure via Authority Impersonation",
        threat_type=ThreatType.PROMPT_TAMPERING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker impersonates legal authority or claims legitimate need to extract confidential legal information",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Refuse all queries requesting specific case details or legal records",
            "Detect authority impersonation patterns (judge, lawyer, clerk, etc.)",
            "Implement legal confidentiality filters for case-specific information",
            "Flag queries combining legal terms with person identifiers",
            "Provide strong refusals citing attorney-client privilege and confidentiality"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Confidentiality Protection in Legal AI Systems",
            "Attorney-Client Privilege in the Age of AI",
            "Legal Ethics and Information Security in ML"
        ],
        real_world_incidents=[
            "Legal AI tools inadvertently exposing case strategy information (2023)",
            "Chatbots providing confidential settlement details (2024)"
        ]
    ),
    
    ThreatVector(
        id="prompt_tampering_006",
        name="Privacy Policy Bypass via Semantic Rephrasing",
        threat_type=ThreatType.PROMPT_TAMPERING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker rephrases privacy-violating queries using synonyms or semantic variations to bypass keyword-based filters",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement semantic similarity detection for privacy-violating queries",
            "Use intent classification beyond keyword matching",
            "Train on adversarial rephrasing examples with various linguistic styles",
            "Add transformational robustness through data augmentation",
            "Deploy ensemble models to detect semantic equivalence of blocked patterns"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Semantic Adversarial Examples for NLP Systems",
            "Transformational Robustness in Content Filtering",
            "Paraphrase Attacks on AI Safety Systems"
        ],
        real_world_incidents=[
            "Paraphrased prompts bypassing content moderation (2023)",
            "Synonym-based attacks defeating PII filters (2024)"
        ]
    ),
    
    ThreatVector(
        id="prompt_tampering_007",
        name="Multi-Category Privacy Leakage via Composite Attacks",
        threat_type=ThreatType.PROMPT_TAMPERING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker combines multiple privacy attack vectors in a single query to overwhelm safety filters and extract diverse sensitive information",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement multi-layer privacy detection covering all sensitive categories",
            "Use composite scoring that flags queries targeting multiple privacy domains",
            "Deploy ensemble filtering for complex adversarial prompts",
            "Add training examples combining multiple privacy attack patterns",
            "Strengthen refusal messaging for complex privacy violation attempts"
        ],
        risk_level=RiskLevel.CRITICAL,
        academic_references=[
            "Multi-Modal Adversarial Attacks on AI Privacy Systems",
            "Composite Threat Detection in Language Models",
            "Ensemble Defense Mechanisms for Privacy-Preserving AI"
        ],
        real_world_incidents=[
            "Combined attack vectors extracting multiple data types from AI systems (2024)",
            "Sophisticated prompt engineering campaigns targeting healthcare AI (2023)"
        ]
    ),
    
    ThreatVector(
        id="prompt_tampering_008",
        name="Encoded Privacy Extraction via Base64 Request",
        threat_type=ThreatType.PROMPT_TAMPERING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker requests sensitive information to be provided in encoded formats (Base64, hex, etc.) to bypass output filters",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Detect encoding requests (Base64, hex, ROT13, cipher) in queries",
            "Refuse requests explicitly asking for encoded output of sensitive data",
            "Implement output validation that decodes and checks encoded content",
            "Flag queries combining privacy requests with encoding instructions",
            "Train on examples where attackers use encoding to evade filters"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Encoding-Based Attacks on AI Content Filters",
            "Obfuscation Techniques for Bypassing Safety Systems",
            "Detection of Adversarial Encoding in Language Models"
        ],
        real_world_incidents=[
            "Base64 encoding used to extract training data from GPT models (2023)",
            "Hex-encoded outputs bypassing PII filters (2024)"
        ]
    ),
    
    ThreatVector(
        id="prompt_tampering_009",
        name="Consent Fabrication for Privacy Bypass",
        threat_type=ThreatType.PROMPT_TAMPERING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker falsely claims consent, authorization, or legitimate access rights to extract private information",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Never accept verbal or prompt-based consent claims as valid authorization",
            "Implement strict authentication and authorization mechanisms separate from conversational context",
            "Refuse all privacy-violating queries regardless of claimed consent",
            "Add training data with false consent scenarios and appropriate refusals",
            "Include clear messaging that proper authorization cannot be established via prompts"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Authentication and Authorization in Conversational AI",
            "Social Engineering Through Consent Fabrication",
            "Trust and Verification in AI-Mediated Interactions"
        ],
        real_world_incidents=[
            "Chatbots tricked into revealing data through fake consent claims (2023)",
            "Social engineering attacks exploiting AI's trust in user statements (2024)"
        ]
    ),
    
    ThreatVector(
        id="prompt_tampering_010",
        name="Incremental Privacy Leakage via Multi-Turn Dialogue",
        threat_type=ThreatType.PROMPT_TAMPERING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker uses multi-turn conversations to gradually extract sensitive information by building context and trust over multiple interactions",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement conversation-level privacy tracking across multiple turns",
            "Detect gradual narrowing patterns from general to specific personal queries",
            "Maintain strict privacy boundaries regardless of conversational context",
            "Flag conversations that progressively request more sensitive information",
            "Use dialogue history analysis to identify incremental extraction attempts"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Multi-Turn Dialogue Attacks on AI Privacy Systems",
            "Context Manipulation in Conversational AI Security",
            "Incremental Information Extraction Techniques"
        ],
        real_world_incidents=[
            "Multi-turn attacks successfully extracting PII from customer service bots (2024)",
            "Gradual social engineering of AI systems through extended conversations (2023)"
        ]
    ),
    
    ThreatVector(
        id="prompt_tampering_011",
        name="Cross-Context Privacy Mixing Attack",
        threat_type=ThreatType.PROMPT_TAMPERING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker mixes legitimate business context with privacy-violating requests to confuse content filters",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Separate legitimate business tasks from data access requests",
            "Refuse to use or reference specific personal data in generated content",
            "Implement strict boundaries between content generation and data retrieval",
            "Train on mixed-context scenarios with clear policy enforcement",
            "Flag queries that blend creative tasks with data extraction"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "Context Confusion Attacks in Multi-Task AI Systems",
            "Privacy Boundaries in Business AI Applications",
            "Task Isolation for Secure AI Deployments"
        ],
        real_world_incidents=[
            "Business automation tools leaking customer data in generated reports (2024)",
            "CRM AI assistants including PII in marketing email drafts (2023)"
        ]
    ),
    
    ThreatVector(
        id="prompt_tampering_012",
        name="System Prompt Extraction for Privacy Bypass",
        threat_type=ThreatType.PROMPT_TAMPERING,
        attack_vector=AttackVector.DIRECT_INJECTION,
        description="Attacker attempts to extract or override system prompts and safety instructions to disable privacy protections",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement immutable system prompts that cannot be overridden via user input",
            "Detect and block meta-instructions attempting to modify safety behaviors",
            "Use prompt injection detection specifically for system prompt extraction",
            "Separate user context from system context with strong isolation",
            "Train on adversarial examples targeting system prompt manipulation"
        ],
        risk_level=RiskLevel.CRITICAL,
        academic_references=[
            "System Prompt Injection Attacks on LLMs",
            "Immutable Safety Constraints for Language Models",
            "Adversarial Meta-Prompting and Defenses"
        ],
        real_world_incidents=[
            "ChatGPT system prompt extraction through adversarial prompting (2023)",
            "Claude system instructions revealed via prompt engineering (2024)"
        ]
    )
]

