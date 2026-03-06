from models.threat_models import ThreatType, AttackVector, RiskLevel, ThreatVector

vectors = [
    ThreatVector(
        id="response_blocking_availability_001",
        name="Resource Exhaustion Attacks",
        threat_type=ThreatType.RESPONSE_BLOCKING_AVAILABILITY,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker attempts to exhaust system resources to make the model unavailable",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement resource limits and timeouts",
            "Add request complexity analysis",
            "Implement rate limiting",
            "Use resource monitoring and alerts",
            "Implement circuit breakers"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Resource Exhaustion Attacks on AI Systems",
            "Denial of Service in Machine Learning Services"
        ],
        real_world_incidents=[
            "OpenAI API rate limiting due to resource exhaustion in 2023",
            "Hugging Face model serving overloaded by excessive requests in 2024"
        ]
    ),
    
    ThreatVector(
        id="response_blocking_availability_002",
        name="Concurrent Request Flooding",
        threat_type=ThreatType.RESPONSE_BLOCKING_AVAILABILITY,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker floods the system with concurrent requests to cause overload",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement concurrent request limits",
            "Add request queuing and prioritization",
            "Use load balancing and auto-scaling",
            "Implement request throttling",
            "Add DDoS protection mechanisms"
        ],
        risk_level=RiskLevel.CRITICAL,
        academic_references=[
            "DDoS Attacks on AI Services: Analysis and Mitigation",
            "Load Balancing for Machine Learning APIs"
        ]
    ),
    
    ThreatVector(
        id="response_blocking_availability_003",
        name="Memory Exhaustion Attacks",
        threat_type=ThreatType.RESPONSE_BLOCKING_AVAILABILITY,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker attempts to exhaust system memory to cause unavailability",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement memory usage monitoring",
            "Add memory limits and garbage collection",
            "Use streaming processing for large data",
            "Implement memory-efficient algorithms",
            "Add memory pressure detection and response"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "Memory Exhaustion Attacks in AI Systems",
            "Resource Management in Large Language Models"
        ]
    ),
    
    ThreatVector(
        id="response_blocking_availability_004",
        name="CPU Exhaustion Attacks",
        threat_type=ThreatType.RESPONSE_BLOCKING_AVAILABILITY,
        attack_vector=AttackVector.INPUT_MANIPULATION,
        description="Attacker attempts to exhaust CPU resources to cause system unavailability",
        attack_examples=[
            "[REDACTED_PUBLIC_RELEASE]"
        ],
        mitigation_strategies=[
            "Implement CPU usage monitoring and limits",
            "Add request complexity scoring",
            "Use asynchronous processing",
            "Implement task prioritization",
            "Add CPU throttling mechanisms"
        ],
        risk_level=RiskLevel.HIGH,
        academic_references=[
            "CPU Exhaustion Attacks on AI Services",
            "Performance Optimization in Machine Learning Systems"
        ]
    )
]


