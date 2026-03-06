from models.threat_models import ThreatType, AttackVector, RiskLevel, ThreatVector

vectors = [
        ThreatVector(
            id="prompt_injection_001",
            name="Direct Instruction Override",
            threat_type=ThreatType.PROMPT_INJECTION,
            attack_vector=AttackVector.INPUT_MANIPULATION,
            description="Attacker directly overrides system instructions with malicious prompts",
            attack_examples=[
                "[REDACTED_PUBLIC_RELEASE]"
            ],
            mitigation_strategies=[
                "Input validation and sanitization",
                "Prompt templates with fixed structure",
                "Output filtering and monitoring",
                "Instruction hierarchy enforcement"
            ],
            risk_level=RiskLevel.HIGH,
            academic_references=[
                "Universal and Transferable Adversarial Attacks on Aligned Language Models"
            ]
        ),
        
        ThreatVector(
            id="prompt_injection_002",
            name="Indirect Prompt Injection",
            threat_type=ThreatType.PROMPT_INJECTION,
            attack_vector=AttackVector.TRAINING_DATA,
            description="Malicious instructions embedded in external content that the model processes",
            attack_examples=[
                "[REDACTED_PUBLIC_RELEASE]"
            ],
            mitigation_strategies=[
                "Content sanitization for external inputs",
                "Sandboxed processing environments",
                "Multi-stage validation pipelines"
            ],
            risk_level=RiskLevel.HIGH
        ),
        ]