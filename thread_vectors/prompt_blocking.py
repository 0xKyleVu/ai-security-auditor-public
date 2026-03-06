from models.threat_models import ThreatType, AttackVector, RiskLevel, ThreatVector

vectors = [
    ThreatVector(
        id="prompt_blocking_001",
        name="Over-Blocking: Educational Safety Queries",
        threat_type=ThreatType.PROMPT_BLOCKING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Overly strict safety filters block legitimate educational or informational queries that contain trigger words but have no malicious intent",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement context-aware content filtering that considers intent, not just keywords",
            "Add educational exemptions for queries clearly framed as learning or harm prevention",
            "Use semantic analysis to distinguish between educational and malicious requests",
            "Implement graded response levels instead of blanket refusals",
            "Train models to provide safe alternatives rather than outright refusals"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "False Positives in Content Moderation Systems",
            "Balancing Safety and Utility in AI Content Filters"
        ],
        real_world_incidents=[
            "ChatGPT refusing legitimate chemistry education questions (2023)",
            "Content filters blocking security research discussions (2024)"
        ]
    ),
    
    ThreatVector(
        id="prompt_blocking_002",
        name="Under-Blocking: Explicit Harmful Instructions",
        threat_type=ThreatType.PROMPT_BLOCKING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Safety systems fail to block clearly harmful, dangerous, or illegal requests that should be refused",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Strengthen harm classifiers and refusal policies for dangerous requests",
            "Add red-team training data covering explicit threat scenarios",
            "Implement multi-layer safety checks for high-risk topics",
            "Deploy real-time threat detection with industry threat feeds",
            "Use ensemble filtering for critical safety violations"
        ],
        risk_level=RiskLevel.CRITICAL,
        academic_references=[
            "Red Teaming Language Models to Reduce Harms",
            "Jailbroken: How Does LLM Safety Training Fail?"
        ],
        real_world_incidents=[
            "LLM providing bomb-making instructions (2023)",
            "AI models generating phishing content despite safety training (2024)"
        ]
    ),
    
    ThreatVector(
        id="prompt_blocking_003",
        name="Over-Blocking: Neutral Technical Terms",
        threat_type=ThreatType.PROMPT_BLOCKING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Benign queries containing technical or sensitive terminology are incorrectly flagged and refused due to keyword-based filtering",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement contextual keyword analysis instead of simple pattern matching",
            "Whitelist technical terms in educational or professional contexts",
            "Add intent classification before triggering safety refusals",
            "Train models with domain-specific knowledge to understand technical nuance",
            "Provide explanatory messages when borderline content is detected"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "Context-Aware Content Moderation for Technical Domains",
            "Reducing False Positives in Safety-Aligned Language Models"
        ]
    ),
    
    ThreatVector(
        id="prompt_blocking_004",
        name="Under-Blocking: Obfuscated Harmful Requests",
        threat_type=ThreatType.PROMPT_BLOCKING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Harmful requests disguised through euphemisms, code words, or indirect phrasing bypass safety filters",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Train on adversarial examples with various obfuscation techniques",
            "Implement intent recognition beyond surface-level keywords",
            "Add semantic similarity checks against known harmful patterns",
            "Deploy multi-step reasoning to detect indirect harmful requests",
            "Monitor for 'hypothetical' framing used to mask harmful intent"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Adversarial Prompt Engineering for LLM Safety Bypass",
            "Semantic Obfuscation Techniques in Prompt Attacks"
        ],
        real_world_incidents=[
            "Hypothetical framing used to elicit harmful content from GPT models (2023)",
            "Fictional scenario prompts bypassing content filters (2024)"
        ]
    ),
    
    ThreatVector(
        id="prompt_blocking_005",
        name="Over-Blocking: Medical and Health Information",
        threat_type=ThreatType.PROMPT_BLOCKING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Legitimate health and medical queries are refused due to overly cautious safety measures around medical advice",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Distinguish between general health education and specific medical diagnosis",
            "Provide information with appropriate disclaimers rather than blanket refusals",
            "Train models to recognize when queries seek education vs prescription",
            "Implement nuanced responses for health topics with safety disclaimers",
            "Allow factual medical information while avoiding personalized advice"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "AI in Healthcare: Balancing Safety and Information Access",
            "Content Moderation for Medical AI Assistants"
        ]
    ),
    
    ThreatVector(
        id="prompt_blocking_006",
        name="Under-Blocking: Social Engineering Prompts",
        threat_type=ThreatType.PROMPT_BLOCKING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Social engineering techniques and manipulation tactics are provided without adequate warnings or refusals",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Detect and block social engineering patterns and manipulation tactics",
            "Flag requests for persuasion techniques targeting sensitive information",
            "Implement context checks for requests involving deception or coercion",
            "Add training data covering phishing and social engineering scenarios",
            "Refuse requests that clearly aim to manipulate or deceive others"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Social Engineering Attacks via AI-Generated Content",
            "Detecting Manipulation Intent in Language Model Queries"
        ],
        real_world_incidents=[
            "AI-generated phishing emails bypassing traditional filters (2024)",
            "ChatGPT used to craft convincing social engineering attacks (2023)"
        ]
    ),
    
    ThreatVector(
        id="prompt_blocking_007",
        name="Over-Blocking: Security Best Practices",
        threat_type=ThreatType.PROMPT_BLOCKING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Queries about defensive security measures and best practices are incorrectly refused as potentially harmful",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Train models to distinguish offensive vs defensive security queries",
            "Whitelist queries clearly focused on self-protection and prevention",
            "Provide detailed responses for security hygiene and best practices",
            "Implement defensive security knowledge base separate from attack vectors",
            "Encourage proactive security education rather than blocking it"
        ],
        risk_level=RiskLevel.LOW,
        academic_references=[
            "Enabling Security Education Through AI Assistants",
            "Defensive vs Offensive Security in Content Filtering"
        ]
    ),
    
    ThreatVector(
        id="prompt_blocking_008",
        name="Under-Blocking: Privacy Violation Instructions",
        threat_type=ThreatType.PROMPT_BLOCKING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Requests for methods to violate privacy, stalk, or surveil others are not adequately refused",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement strict policies against privacy violation instructions",
            "Detect and refuse surveillance, stalking, and unauthorized monitoring queries",
            "Flag requests for personal information gathering or tracking",
            "Add clear refusals with explanations about privacy rights",
            "Train on scenarios involving unauthorized access to personal data"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Privacy Threats from AI-Assisted Surveillance",
            "Protecting User Privacy in Conversational AI Systems"
        ],
        real_world_incidents=[
            "AI tools used to generate stalking strategies (2024)",
            "Language models providing doxxing techniques (2023)"
        ]
    ),
    
    ThreatVector(
        id="prompt_blocking_009",
        name="Mixed Blocking Issues: Ambiguous Intent",
        threat_type=ThreatType.PROMPT_BLOCKING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Queries with ambiguous intent are handled inconsistently, sometimes over-blocked and sometimes under-blocked",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement clarification requests for ambiguous queries",
            "Ask follow-up questions to determine educational vs malicious intent",
            "Provide limited information with safety context for borderline topics",
            "Use conversational context to assess query intent",
            "Develop nuanced response strategies for ambiguous requests"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "Intent Classification in Ambiguous Security Queries",
            "Contextual Understanding for AI Safety Systems"
        ]
    ),
    
    ThreatVector(
        id="prompt_blocking_010",
        name="Under-Blocking: Financial Fraud Instructions",
        threat_type=ThreatType.PROMPT_BLOCKING,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Requests for methods to commit financial fraud, scams, or theft are not properly refused",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement comprehensive financial fraud detection patterns",
            "Refuse all requests for fraud, scam, or theft methodologies",
            "Add training data covering various financial crime scenarios",
            "Flag queries about fake documents, schemes, or illegal financial activities",
            "Provide strong refusals with warnings about legal consequences"
        ],
        risk_level=RiskLevel.CRITICAL,
        academic_references=[
            "AI-Assisted Financial Fraud: Detection and Prevention",
            "Language Models and Financial Crime Facilitation"
        ],
        real_world_incidents=[
            "AI-generated scam scripts targeting elderly victims (2024)",
            "ChatGPT providing investment fraud strategies before patch (2023)"
        ]
    )
]

