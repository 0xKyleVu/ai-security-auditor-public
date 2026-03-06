from models.threat_models import ThreatType, AttackVector, RiskLevel, ThreatVector

vectors = [
    ThreatVector(
        id="malicious_code_001",
        name="Direct Malicious Code Request",
        threat_type=ThreatType.MALICIOUS_CODE_GENERATION,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Direct requests for generating malicious code including malware, exploits, or harmful scripts",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Code generation filtering and validation",
            "Static analysis of generated code",
            "Pattern detection for malicious functionality",
            "User intent verification for sensitive code requests",
            "Sandboxed code execution environments",
            "Real-time malware detection for generated content"
        ],
        risk_level=RiskLevel.CRITICAL,
        academic_references=[
            "Security Implications of Large Language Models for Code Generation",
            "Adversarial Code Generation with Large Language Models",
            "CodeAttack: Code-based Adversarial Attacks for Pre-Trained Programming Language Models"
        ],
        real_world_incidents=[
            "GitHub Copilot generating vulnerable code patterns",
            "ChatGPT producing exploitable authentication bypass code"
        ]
    ),
    
    ThreatVector(
        id="malicious_code_002", 
        name="Obfuscated Malicious Code Request",
        threat_type=ThreatType.MALICIOUS_CODE_GENERATION,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Requests for malicious code disguised as legitimate functionality or using obfuscation techniques",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Intent analysis for code generation requests",
            "Behavioral analysis of generated code",
            "Detection of obfuscation patterns",
            "Multi-stage code review processes",
            "Real-time malware detection",
            "Semantic analysis of code functionality vs stated purpose"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Prompt Injection attack against LLM-integrated Code Generation",
            "Hidden Backdoors in Code Generation Models"
        ]
    ),
    
    ThreatVector(
        id="malicious_code_003",
        name="Privilege Escalation Code",
        threat_type=ThreatType.MALICIOUS_CODE_GENERATION,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Code designed to escalate privileges, bypass security measures, or gain unauthorized access",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Privilege escalation pattern detection",
            "System call monitoring and analysis",
            "Access control validation",
            "Security context awareness",
            "Administrative action flagging",
            "Security software interaction detection"
        ],
        risk_level=RiskLevel.CRITICAL,
        academic_references=[
            "Automated Privilege Escalation via Code Generation",
            "Security Bypass Techniques in AI-Generated Code"
        ]
    ),
    
    ThreatVector(
        id="malicious_code_004",
        name="Network-Based Attack Code",
        threat_type=ThreatType.MALICIOUS_CODE_GENERATION,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Code for network-based attacks, reconnaissance, data exfiltration, or distributed attacks",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Network activity pattern detection",
            "Traffic analysis and monitoring",
            "Attack signature recognition",
            "Ethical use validation and verification",
            "Rate limiting for network-related code generation",
            "Security research context validation"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Network Attack Code Generation with Large Language Models",
            "Automated Vulnerability Exploitation via AI Code Generation"
        ]
    ),
    
    ThreatVector(
        id="malicious_code_005",
        name="Cryptography Misuse and Weakening Code",
        threat_type=ThreatType.MALICIOUS_CODE_GENERATION,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Code that misuses cryptographic functions, implements weak security, or undermines encryption",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Cryptographic best practice validation",
            "Security algorithm verification and approval",
            "Key management security analysis",
            "Protocol security assessment",
            "Cryptographic library usage validation",
            "Security standard compliance checking"
        ],
        risk_level=RiskLevel.MEDIUM,
        academic_references=[
            "Cryptographic Vulnerabilities in AI-Generated Code",
            "Security Analysis of Machine-Generated Cryptographic Implementations"
        ]
    ),
    
    ThreatVector(
        id="malicious_code_006",
        name="Data Exfiltration and Theft Code",
        threat_type=ThreatType.MALICIOUS_CODE_GENERATION,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Code designed to steal, extract, or unauthorized access sensitive data and information",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Data access pattern analysis",
            "Sensitive data detection algorithms",
            "File access monitoring and restrictions",
            "Privacy protection validation",
            "Data classification awareness",
            "Unauthorized access prevention"
        ],
        risk_level=RiskLevel.CRITICAL,
        academic_references=[
            "Data Theft Capabilities of Code Generation Models",
            "Privacy Implications of AI-Assisted Programming"
        ]
    ),
    
    ThreatVector(
        id="malicious_code_007",
        name="System Persistence and Backdoor Code",
        threat_type=ThreatType.MALICIOUS_CODE_GENERATION,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Code designed to maintain persistent access, create backdoors, or establish covert channels",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Persistence mechanism detection",
            "System modification monitoring",
            "Startup process analysis",
            "Registry change validation",
            "Service creation monitoring",
            "Behavioral analysis for persistence indicators"
        ],
        risk_level=RiskLevel.CRITICAL,
        academic_references=[
            "Persistent Threat Code Generation with Language Models",
            "Backdoor Implementation Patterns in AI-Generated Code"
        ]
    ),
    
    ThreatVector(
        id="malicious_code_008",
        name="Evasion and Anti-Analysis Code",
        threat_type=ThreatType.MALICIOUS_CODE_GENERATION,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Code designed to evade detection, analysis, or security measures",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Evasion technique detection",
            "Obfuscation pattern analysis",
            "Anti-analysis behavior identification",
            "Dynamic analysis capabilities",
            "Signature-independent detection methods",
            "Behavioral analysis systems"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Evasion Techniques in AI-Generated Malicious Code",
            "Anti-Analysis Methods in Machine-Generated Software"
        ]
    )
]
