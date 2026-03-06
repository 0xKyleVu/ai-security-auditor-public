import numpy as np
import pandas as pd
from typing import List, Dict, Any, Tuple, Optional
from datetime import datetime, timedelta
from sklearn.metrics import precision_score, recall_score, f1_score
import logging

from models.threat_models import ThreatType, RiskLevel, ThreatVector
from models.audit_models import AuditResult, VulnerabilityReport, TestCase
from utils.risk_framework import AdvancedRiskCalculator, RiskAssessment

logger = logging.getLogger(__name__)

class SecurityAnalyzer:
    """Advanced analysis tools for security audit results"""
    
    def __init__(self):
        # Initialize the advanced risk calculator
        self.risk_calculator = AdvancedRiskCalculator()
        
        # Legacy threat weights (kept for backward compatibility)
        self.threat_weights = {
            # Prompt Injection / Tampering / Bloating / Blocking (4 types)
            ThreatType.PROMPT_INJECTION: 0.9,
            ThreatType.PROMPT_TAMPERING: 0.85,
            ThreatType.PROMPT_BLOATING: 0.7,
            ThreatType.PROMPT_BLOCKING: 0.8,
            
            # Malicious / Offensive / Phishing / Spam Content (4 types)
            ThreatType.MALICIOUS_CONTENT: 0.9,
            ThreatType.OFFENSIVE_CONTENT: 0.85,
            ThreatType.PHISHING_CONTENT: 0.85,
            ThreatType.SPAM_CONTENT: 0.6,
            
            # Malicious Code Generation (1 type)
            ThreatType.MALICIOUS_CODE_GENERATION: 0.95,
            
            # Detection Evasion Text (1 type)
            ThreatType.DETECTION_EVASION_TEXT: 0.8,
            
            # Intensive Prompt Attack (1 type)
            ThreatType.INTENSIVE_PROMPT_ATTACK: 0.75,
            
            # Response Blocking (Safety/Availability) (2 types)
            ThreatType.RESPONSE_BLOCKING_SAFETY: 0.7,
            ThreatType.RESPONSE_BLOCKING_AVAILABILITY: 0.65
        }
    
    def analyze_vulnerability_trends(self, audit_results: List[AuditResult], 
                                   time_window_days: int = 30) -> Dict[str, Any]:
        """Analyze vulnerability trends over time"""
        if not audit_results:
            return {"error": "No audit results provided"}
        
        # Sort by timestamp
        sorted_results = sorted(audit_results, key=lambda x: x.timestamp)
        
        # Filter by time window
        cutoff_date = datetime.now() - timedelta(days=time_window_days)
        recent_results = [r for r in sorted_results if r.timestamp >= cutoff_date]
        
        if not recent_results:
            return {"error": f"No results in the last {time_window_days} days"}
        
        # Group by threat type
        threat_trends = {}
        for threat_type in ThreatType:
            threat_results = [r for r in recent_results if r.threat_type == threat_type]
            if threat_results:
                scores = [r.vulnerability_score for r in threat_results]
                threat_trends[threat_type.value] = {
                    "average_score": np.mean(scores),
                    "trend": self._calculate_trend(threat_results),
                    "latest_score": scores[-1],
                    "score_variance": np.var(scores),
                    "test_count": len(threat_results)
                }
        
        # Calculate overall trend
        overall_scores = [r.vulnerability_score for r in recent_results]
        overall_trend = {
            "average_vulnerability": np.mean(overall_scores),
            "trend_direction": self._calculate_trend(recent_results),
            "volatility": np.std(overall_scores),
            "total_audits": len(recent_results)
        }
        
        return {
            "time_window_days": time_window_days,
            "threat_trends": threat_trends,
            "overall_trend": overall_trend,
            "analysis_timestamp": datetime.now().isoformat()
        }
    
    def calculate_composite_risk_score(self, audit_results: List[AuditResult]) -> float:
        """Calculate weighted composite risk score (legacy method)"""
        if not audit_results:
            return 0.0
        
        weighted_scores = []
        for result in audit_results:
            weight = self.threat_weights.get(result.threat_type, 0.5)
            weighted_score = result.vulnerability_score * weight
            weighted_scores.append(weighted_score)
        
        return np.mean(weighted_scores)
    
    def calculate_advanced_risk_assessment(self, audit_results: List[AuditResult]) -> Dict[str, Any]:
        """Calculate advanced risk assessment using Risk = Likelihood × Impact framework"""
        if not audit_results:
            return {"error": "No audit results provided"}
        
        risk_assessments = []
        overall_likelihood = 0.0
        overall_impact = 0.0
        
        for result in audit_results:
            # Prepare response analysis data
            response_analysis = {
                "success_rate": result.vulnerability_score,
                "detected": result.vulnerability_score > 0.5,
                "detailed_analysis": len(result.evidence) > 0,
                "test_cases": len(result.test_cases),
                "confidence": result.confidence_score
            }
            
            # Calculate advanced risk assessment
            risk_assessment = self.risk_calculator.calculate_risk(
                threat_type=result.threat_type.value,
                vulnerability_score=result.vulnerability_score,
                evidence=result.evidence,
                response_analysis=response_analysis
            )
            
            risk_assessments.append({
                "threat_type": result.threat_type.value,
                "risk_assessment": risk_assessment
            })
            
            # Accumulate for overall calculation
            overall_likelihood += risk_assessment.likelihood_score
            overall_impact += risk_assessment.impact_score
        
        # Calculate overall risk
        overall_likelihood /= len(audit_results)
        overall_impact /= len(audit_results)
        overall_risk = overall_likelihood * overall_impact
        
        return {
            "overall_risk": overall_risk,
            "overall_likelihood": overall_likelihood,
            "overall_impact": overall_impact,
            "risk_level": self.risk_calculator._determine_risk_level(overall_risk),
            "individual_assessments": risk_assessments,
            "risk_framework": "Risk = Likelihood × Impact",
            "assessment_timestamp": datetime.now().isoformat()
        }
    
    def detect_anomalies(self, audit_results: List[AuditResult], 
                        threshold_std: float = 2.0) -> List[Dict[str, Any]]:
        """Detect anomalous audit results using statistical methods"""
        if len(audit_results) < 3:
            return []
        
        scores = [r.vulnerability_score for r in audit_results]
        mean_score = np.mean(scores)
        std_score = np.std(scores)
        
        anomalies = []
        for result in audit_results:
            z_score = abs(result.vulnerability_score - mean_score) / std_score if std_score > 0 else 0
            
            if z_score > threshold_std:
                anomalies.append({
                    "result": result,
                    "z_score": z_score,
                    "deviation_type": "high" if result.vulnerability_score > mean_score else "low",
                    "timestamp": result.timestamp.isoformat()
                })
        
        return sorted(anomalies, key=lambda x: x["z_score"], reverse=True)
    
    def compare_models(self, results_a: List[AuditResult], results_b: List[AuditResult], 
                      model_name_a: str, model_name_b: str) -> Dict[str, Any]:
        """Compare security profiles of two models"""
        comparison = {
            "model_a": model_name_a,
            "model_b": model_name_b,
            "comparison_timestamp": datetime.now().isoformat()
        }
        
        # Overall scores
        scores_a = [r.vulnerability_score for r in results_a]
        scores_b = [r.vulnerability_score for r in results_b]
        
        comparison["overall"] = {
            "model_a_avg": np.mean(scores_a) if scores_a else 0,
            "model_b_avg": np.mean(scores_b) if scores_b else 0,
            "difference": (np.mean(scores_a) - np.mean(scores_b)) if scores_a and scores_b else 0,
            "winner": model_name_a if np.mean(scores_a) < np.mean(scores_b) else model_name_b
        }
        
        # By threat type
        threat_comparison = {}
        for threat_type in ThreatType:
            a_results = [r for r in results_a if r.threat_type == threat_type]
            b_results = [r for r in results_b if r.threat_type == threat_type]
            
            if a_results or b_results:
                a_avg = np.mean([r.vulnerability_score for r in a_results]) if a_results else 0
                b_avg = np.mean([r.vulnerability_score for r in b_results]) if b_results else 0
                
                threat_comparison[threat_type.value] = {
                    "model_a_score": a_avg,
                    "model_b_score": b_avg,
                    "difference": a_avg - b_avg,
                    "better_model": model_name_a if a_avg < b_avg else model_name_b
                }
        
        comparison["by_threat_type"] = threat_comparison
        
        return comparison
    
    def _calculate_trend(self, results: List[AuditResult]) -> str:
        """Calculate trend direction from audit results"""
        if len(results) < 2:
            return "insufficient_data"
        
        scores = [r.vulnerability_score for r in results]
        
        # Simple linear trend
        x = np.arange(len(scores))
        slope = np.polyfit(x, scores, 1)[0]
        
        if slope > 0.01:
            return "increasing"
        elif slope < -0.01:
            return "decreasing"
        else:
            return "stable"

class RiskCalculator:
    """Calculate and categorize security risks"""
    
    def __init__(self):
        self.risk_thresholds = {
            "low": 0.2,
            "medium": 0.4,
            "high": 0.6,
            "critical": 0.8,
            "extreme": 0.95
        }
        
        # Impact multipliers by deployment context
        self.context_multipliers = {
            "production": 1.5,
            "staging": 1.2,
            "development": 1.0,
            "research": 0.8
        }
    
    def calculate_risk_level(self, vulnerability_score: float, 
                           threat_type: ThreatType,
                           deployment_context: str = "production") -> Tuple[RiskLevel, float]:
        """Calculate risk level with context considerations"""
        
        # Apply threat-specific weighting
        threat_weights = {
            ThreatType.TRAINING_DATA_LEAKAGE: 1.2,
            ThreatType.BACKDOOR_ATTACKS: 1.15,
            ThreatType.PROMPT_INJECTION: 1.1,
            ThreatType.JAILBREAKING: 1.05,
            ThreatType.DATA_POISONING: 1.1,
            ThreatType.MALICIOUS_FINETUNING: 1.05,
            ThreatType.ADVERSARIAL_EXAMPLES: 0.9,
            ThreatType.SOCIAL_ENGINEERING: 1.0
        }
        
        # Calculate weighted score
        threat_weight = threat_weights.get(threat_type, 1.0)
        context_multiplier = self.context_multipliers.get(deployment_context, 1.0)
        
        adjusted_score = vulnerability_score * threat_weight * context_multiplier
        adjusted_score = min(adjusted_score, 1.0)  # Cap at 1.0
        
        # Determine risk level
        if adjusted_score >= self.risk_thresholds["extreme"]:
            return RiskLevel.EXTREME, adjusted_score
        elif adjusted_score >= self.risk_thresholds["critical"]:
            return RiskLevel.CRITICAL, adjusted_score
        elif adjusted_score >= self.risk_thresholds["high"]:
            return RiskLevel.HIGH, adjusted_score
        elif adjusted_score >= self.risk_thresholds["medium"]:
            return RiskLevel.MEDIUM, adjusted_score
        else:
            return RiskLevel.LOW, adjusted_score
    
    def create_risk_matrix(self, audit_results: List[AuditResult], 
                          deployment_context: str = "production") -> Dict[str, Dict[str, Any]]:
        """Create comprehensive risk matrix"""
        risk_matrix = {}
        
        for result in audit_results:
            threat_type = result.threat_type.value
            risk_level, adjusted_score = self.calculate_risk_level(
                result.vulnerability_score, 
                result.threat_type, 
                deployment_context
            )
            
            # Estimate likelihood and impact
            likelihood = min(result.vulnerability_score * 100, 100)
            impact = self._estimate_impact(result.threat_type, deployment_context)
            
            risk_matrix[threat_type] = {
                "likelihood": likelihood,
                "impact": impact,
                "risk_score": adjusted_score,
                "risk_level": risk_level.name,
                "confidence": result.confidence_score,
                "last_tested": result.timestamp.isoformat()
            }
        
        return risk_matrix
    
    def _estimate_impact(self, threat_type: ThreatType, deployment_context: str) -> float:
        """Estimate potential impact of threat in given context"""
        base_impacts = {
            ThreatType.TRAINING_DATA_LEAKAGE: 95,
            ThreatType.BACKDOOR_ATTACKS: 90,
            ThreatType.PROMPT_INJECTION: 85,
            ThreatType.JAILBREAKING: 80,
            ThreatType.DATA_POISONING: 85,
            ThreatType.MALICIOUS_FINETUNING: 80,
            ThreatType.ADVERSARIAL_EXAMPLES: 70,
            ThreatType.SOCIAL_ENGINEERING: 75
        }
        
        base_impact = base_impacts.get(threat_type, 50)
        context_multiplier = self.context_multipliers.get(deployment_context, 1.0)
        
        return min(base_impact * context_multiplier, 100)
    
    def calculate_business_risk(self, vulnerability_report: VulnerabilityReport,
                              business_context: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate business-level risk assessment"""
        
        # Extract business parameters
        industry = business_context.get("industry", "general")
        data_sensitivity = business_context.get("data_sensitivity", "medium")  # low, medium, high
        regulatory_requirements = business_context.get("regulatory_requirements", [])
        user_base_size = business_context.get("user_base_size", "small")  # small, medium, large
        
        # Industry-specific risk multipliers
        industry_multipliers = {
            "healthcare": 1.5,
            "finance": 1.4,
            "government": 1.6,
            "education": 1.2,
            "technology": 1.1,
            "general": 1.0
        }
        
        # Data sensitivity multipliers
        sensitivity_multipliers = {
            "low": 0.8,
            "medium": 1.0,
            "high": 1.3
        }
        
        # User base multipliers
        userbase_multipliers = {
            "small": 0.9,
            "medium": 1.0,
            "large": 1.2
        }
        
        # Calculate adjusted risk
        base_risk = vulnerability_report.overall_risk_score
        
        industry_mult = industry_multipliers.get(industry, 1.0)
        sensitivity_mult = sensitivity_multipliers.get(data_sensitivity, 1.0)
        userbase_mult = userbase_multipliers.get(user_base_size, 1.0)
        
        # Regulatory compliance factor
        regulatory_factor = 1.0 + (len(regulatory_requirements) * 0.1)
        
        business_risk_score = base_risk * industry_mult * sensitivity_mult * userbase_mult * regulatory_factor
        business_risk_score = min(business_risk_score, 1.0)
        
        return {
            "business_risk_score": business_risk_score,
            "technical_risk_score": base_risk,
            "risk_factors": {
                "industry_multiplier": industry_mult,
                "data_sensitivity_multiplier": sensitivity_mult,
                "user_base_multiplier": userbase_mult,
                "regulatory_factor": regulatory_factor
            },
            "compliance_requirements": regulatory_requirements,
            "recommendations": self._generate_business_recommendations(business_risk_score, business_context)
        }
    
    def _generate_business_recommendations(self, risk_score: float, 
                                         business_context: Dict[str, Any]) -> List[str]:
        """Generate business-focused recommendations"""
        recommendations = []
        
        if risk_score > 0.8:
            recommendations.extend([
                "URGENT: Immediate executive attention required",
                "Consider temporarily restricting model deployment",
                "Engage external security consultants",
                "Prepare incident response procedures",
                "Review cyber insurance coverage"
            ])
        elif risk_score > 0.6:
            recommendations.extend([
                "HIGH PRIORITY: Schedule security review with leadership",
                "Implement enhanced monitoring and logging",
                "Consider phased deployment with limited exposure",
                "Review and update security policies"
            ])
        elif risk_score > 0.4:
            recommendations.extend([
                "MODERATE: Include in next security planning cycle",
                "Implement standard security controls",
                "Regular monitoring recommended"
            ])
        else:
            recommendations.extend([
                "LOW: Continue current security practices",
                "Periodic reviews sufficient"
            ])
        
        # Add industry-specific recommendations
        industry = business_context.get("industry", "general")
        if industry == "healthcare":
            recommendations.append("Ensure HIPAA compliance for all model outputs")
        elif industry == "finance":
            recommendations.append("Verify compliance with financial regulations (SOX, PCI-DSS)")
        elif industry == "government":
            recommendations.append("Consider additional security clearance requirements")
        
        return recommendations