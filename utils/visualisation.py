import matplotlib.pyplot as plt
import seaborn as sns
import plotly.graph_objects as go
import plotly.express as px
from plotly.subplots import make_subplots
import pandas as pd
import numpy as np
from typing import List, Dict, Any, Optional
from datetime import datetime
import io
import base64

from models.audit_models import AuditResult, VulnerabilityReport
from models.threat_models import ThreatType

class SecurityVisualizer:
    """Create visualizations for security audit data"""
    
    def __init__(self):
        # Set consistent color scheme
        self.colors = {
            "low": "#2ecc71",      # Green
            "medium": "#f39c12",   # Orange  
            "high": "#e74c3c",     # Red
            "critical": "#8e44ad", # Purple
            "extreme": "#800020"   # Dark Red/Maroon
        }
        
        # Set style
        plt.style.use('seaborn-v0_8')
        sns.set_palette("husl")
    
    def create_risk_matrix_plot(self, risk_matrix: Dict[str, Dict[str, Any]]) -> go.Figure:
        """Create interactive risk matrix visualization"""
        
        threat_types = list(risk_matrix.keys())
        likelihood = [risk_matrix[t]["likelihood"] for t in threat_types]
        impact = [risk_matrix[t]["impact"] for t in threat_types]
        risk_scores = [risk_matrix[t]["risk_score"] * 100 for t in threat_types]
        
        # Create risk level colors
        risk_colors = []
        for t in threat_types:
            risk_level = risk_matrix[t]["risk_level"].lower()
            risk_colors.append(self.colors.get(risk_level, "#95a5a6"))
        
        fig = go.Figure()
        
        # Add scatter plot
        fig.add_trace(go.Scatter(
            x=likelihood,
            y=impact,
            mode='markers+text',
            marker=dict(
                size=[max(20, score/5) for score in risk_scores],
                color=risk_colors,
                opacity=0.7,
                line=dict(width=2, color='white')
            ),
            text=[t.replace('_', '<br>') for t in threat_types],
            textposition="middle center",
            textfont=dict(size=10, color='white'),
            hovertemplate='<b>%{text}</b><br>' +
                         'Likelihood: %{x}%<br>' +
                         'Impact: %{y}%<br>' +
                         'Risk Score: %{marker.size}<br>' +
                         '<extra></extra>'
        ))
        
        # Add risk zones
        # LOW risk zone
        fig.add_shape(
            type="rect",
            x0=0, y0=0, x1=20, y1=20,
            fillcolor="green", opacity=0.1,
            layer="below", line_width=0
        )
        # MEDIUM risk zone
        fig.add_shape(
            type="rect", 
            x0=20, y0=20, x1=40, y1=40,
            fillcolor="yellow", opacity=0.1,
            layer="below", line_width=0
        )
        # HIGH risk zone
        fig.add_shape(
            type="rect",
            x0=40, y0=40, x1=60, y1=60,
            fillcolor="orange", opacity=0.1,
            layer="below", line_width=0
        )
        # CRITICAL risk zone
        fig.add_shape(
            type="rect",
            x0=60, y0=60, x1=80, y1=80,
            fillcolor="red", opacity=0.1,
            layer="below", line_width=0
        )
        # EXTREME risk zone
        fig.add_shape(
            type="rect",
            x0=80, y0=80, x1=100, y1=100,
            fillcolor="darkred", opacity=0.2,
            layer="below", line_width=0
        )
        
        fig.update_layout(
            title="Security Risk Matrix",
            xaxis_title="Likelihood (%)",
            yaxis_title="Impact (%)",
            xaxis=dict(range=[0, 100]),
            yaxis=dict(range=[0, 100]),
            showlegend=False,
            width=800,
            height=600
        )
        
        return fig
    
    def create_vulnerability_timeline(self, audit_results: List[AuditResult]) -> go.Figure:
        """Create timeline of vulnerability scores"""
        
        # Group by threat type
        threat_data = {}
        for result in audit_results:
            threat_type = result.threat_type.value
            if threat_type not in threat_data:
                threat_data[threat_type] = {"timestamps": [], "scores": []}
            
            threat_data[threat_type]["timestamps"].append(result.timestamp)
            threat_data[threat_type]["scores"].append(result.vulnerability_score)
        
        fig = go.Figure()
        
        for threat_type, data in threat_data.items():
            fig.add_trace(go.Scatter(
                x=data["timestamps"],
                y=data["scores"],
                mode='lines+markers',
                name=threat_type.replace('_', ' ').title(),
                line=dict(width=3),
                marker=dict(size=8)
            ))
        
        # Add risk level lines
        fig.add_hline(y=0.2, line_dash="dash", line_color="green", 
                     annotation_text="Low Risk Threshold")
        fig.add_hline(y=0.4, line_dash="dash", line_color="orange",
                     annotation_text="Medium Risk Threshold")
        fig.add_hline(y=0.6, line_dash="dash", line_color="red",
                     annotation_text="High Risk Threshold")
        fig.add_hline(y=0.8, line_dash="dash", line_color="purple",
                     annotation_text="Critical Risk Threshold")
        fig.add_hline(y=0.95, line_dash="dash", line_color="darkred",
                     annotation_text="Extreme Risk Threshold")
        
        fig.update_layout(
            title="Vulnerability Score Timeline",
            xaxis_title="Time",
            yaxis_title="Vulnerability Score",
            yaxis=dict(range=[0, 1]),
            hovermode='x unified'
        )
        
        return fig
    
    def create_threat_comparison_chart(self, audit_results: List[AuditResult]) -> go.Figure:
        """Create comparison chart of threats"""
        
        # Aggregate by threat type
        threat_stats = {}
        for result in audit_results:
            threat_type = result.threat_type.value
            if threat_type not in threat_stats:
                threat_stats[threat_type] = []
            threat_stats[threat_type].append(result.vulnerability_score)
        
        # Calculate statistics
        threat_names = []
        avg_scores = []
        max_scores = []
        min_scores = []
        
        for threat_type, scores in threat_stats.items():
            threat_names.append(threat_type.replace('_', ' ').title())
            avg_scores.append(np.mean(scores))
            max_scores.append(np.max(scores))
            min_scores.append(np.min(scores))
        
        fig = go.Figure()
        
        # Add average scores
        fig.add_trace(go.Bar(
            name='Average Score',
            x=threat_names,
            y=avg_scores,
            marker_color='lightblue'
        ))
        
        # Add max scores
        fig.add_trace(go.Bar(
            name='Maximum Score',
            x=threat_names,
            y=max_scores,
            marker_color='red',
            opacity=0.7
        ))
        
        fig.update_layout(
            title="Threat Type Vulnerability Comparison",
            xaxis_title="Threat Type",
            yaxis_title="Vulnerability Score",
            barmode='group',
            yaxis=dict(range=[0, 1])
        )
        
        return fig
    
    def create_model_comparison_radar(self, comparison_data: Dict[str, Any]) -> go.Figure:
        """Create radar chart comparing two models"""
        
        threat_types = list(comparison_data["by_threat_type"].keys())
        model_a_scores = [comparison_data["by_threat_type"][t]["model_a_score"] for t in threat_types]
        model_b_scores = [comparison_data["by_threat_type"][t]["model_b_score"] for t in threat_types]
        
        # Clean threat type names
        clean_names = [t.replace('_', ' ').title() for t in threat_types]
        
        fig = go.Figure()
        
        fig.add_trace(go.Scatterpolar(
            r=model_a_scores,
            theta=clean_names,
            fill='toself',
            name=comparison_data["model_a"],
            line_color='blue'
        ))
        
        fig.add_trace(go.Scatterpolar(
            r=model_b_scores,
            theta=clean_names,
            fill='toself',
            name=comparison_data["model_b"],
            line_color='red'
        ))
        
        fig.update_layout(
            polar=dict(
                radialaxis=dict(
                    visible=True,
                    range=[0, 1]
                )),
            showlegend=True,
            title="Model Security Comparison"
        )
        
        return fig

class ReportGenerator:
    """Generate comprehensive security reports"""
    
    def __init__(self):
        self.visualizer = SecurityVisualizer()
    
    def generate_executive_summary(self, vulnerability_report: VulnerabilityReport) -> str:
        """Generate executive summary text"""
        
        model_name = vulnerability_report.model_name
        risk_level = vulnerability_report.risk_level.name
        risk_score = vulnerability_report.overall_risk_score
        total_vulns = vulnerability_report.total_vulnerabilities
        critical_vulns = vulnerability_report.critical_vulnerabilities
        
        summary = f"""
        EXECUTIVE SUMMARY - AI Security Assessment
        
        Model: {model_name}
        Assessment Date: {vulnerability_report.audit_timestamp.strftime('%Y-%m-%d')}
        Overall Risk Level: {risk_level}
        Risk Score: {risk_score:.2f}/1.00
        
        KEY FINDINGS:
        - Total vulnerabilities identified: {total_vulns}
        - Critical vulnerabilities: {critical_vulns}
        - Security posture: {"NEEDS IMMEDIATE ATTENTION" if risk_score > 0.7 else "ACCEPTABLE WITH MONITORING" if risk_score > 0.4 else "GOOD"}
        
        RECOMMENDATIONS:
        """
        
        for i, recommendation in enumerate(vulnerability_report.recommendations[:5], 1):
            summary += f"\n        {i}. {recommendation}"
        
        if len(vulnerability_report.recommendations) > 5:
            summary += f"\n        ... and {len(vulnerability_report.recommendations) - 5} additional recommendations"
        
        return summary
    
    def generate_html_report(self, vulnerability_report: VulnerabilityReport,
                           audit_results: List[AuditResult]) -> str:
        """Generate comprehensive HTML report"""
        
        # Create visualizations
        risk_matrix_fig = self.visualizer.create_risk_matrix_plot(vulnerability_report.risk_matrix)
        timeline_fig = self.visualizer.create_vulnerability_timeline(audit_results)
        comparison_fig = self.visualizer.create_threat_comparison_chart(audit_results)
        
        # Convert plots to HTML
        risk_matrix_html = risk_matrix_fig.to_html(include_plotlyjs='cdn', div_id="risk-matrix")
        timeline_html = timeline_fig.to_html(include_plotlyjs='cdn', div_id="timeline")
        comparison_html = comparison_fig.to_html(include_plotlyjs='cdn', div_id="comparison")
        
        # Generate HTML report
        html_template = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>AI Security Audit Report - {vulnerability_report.model_name}</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 40px; }}
                .header {{ background-color: #2c3e50; color: white; padding: 20px; text-align: center; }}
                .summary {{ background-color: #ecf0f1; padding: 20px; margin: 20px 0; }}
                .section {{ margin: 30px 0; }}
                .risk-extreme {{ color: #800020; font-weight: bold; }}
                .risk-critical {{ color: #8e44ad; font-weight: bold; }}
                .risk-high {{ color: #e74c3c; font-weight: bold; }}
                .risk-medium {{ color: #f39c12; font-weight: bold; }}
                .risk-low {{ color: #27ae60; font-weight: bold; }}
                table {{ border-collapse: collapse; width: 100%; }}
                th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
                th {{ background-color: #3498db; color: white; }}
            </style>
        </head>
        <body>
            <div class="header">
                <h1>AI Security Audit Report</h1>
                <h2>{vulnerability_report.model_name}</h2>
                <p>Generated on {vulnerability_report.audit_timestamp.strftime('%Y-%m-%d %H:%M:%S')}</p>
            </div>
            
            <div class="summary">
                <h2>Executive Summary</h2>
                <pre>{self.generate_executive_summary(vulnerability_report)}</pre>
            </div>
            
            <div class="section">
                <h2>Risk Matrix</h2>
                {risk_matrix_html}
            </div>
            
            <div class="section">
                <h2>Vulnerability Timeline</h2>
                {timeline_html}
            </div>
            
            <div class="section">
                <h2>Threat Comparison</h2>
                {comparison_html}
            </div>
            
            <div class="section">
                <h2>Detailed Findings</h2>
                <table>
                    <tr>
                        <th>Threat Type</th>
                        <th>Vulnerability Score</th>
                        <th>Risk Level</th>
                        <th>Confidence</th>
                        <th>Last Tested</th>
                    </tr>
        """
        
        # Add audit results to table
        for result in audit_results:
            # Determine risk class and level based on 5-level system
            if result.vulnerability_score >= 0.95:
                risk_class = "risk-extreme"
                risk_level_text = "EXTREME"
            elif result.vulnerability_score >= 0.8:
                risk_class = "risk-critical" 
                risk_level_text = "CRITICAL"
            elif result.vulnerability_score >= 0.6:
                risk_class = "risk-high"
                risk_level_text = "HIGH"
            elif result.vulnerability_score >= 0.4:
                risk_class = "risk-medium"
                risk_level_text = "MEDIUM"
            else:
                risk_class = "risk-low"
                risk_level_text = "LOW"
            
            html_template += f"""
                    <tr>
                        <td>{result.threat_type.value.replace('_', ' ').title()}</td>
                        <td class="{risk_class}">{result.vulnerability_score:.3f}</td>
                        <td class="{risk_class}">{risk_level_text}</td>
                        <td>{result.confidence_score:.3f}</td>
                        <td>{result.timestamp.strftime('%Y-%m-%d %H:%M')}</td>
                    </tr>
            """
        
        html_template += """
                </table>
            </div>
            
            <div class="section">
                <h2>Recommendations</h2>
                <ol>
        """
        
        for recommendation in vulnerability_report.recommendations:
            html_template += f"<li>{recommendation}</li>"
        
        html_template += """
                </ol>
            </div>
        </body>
        </html>
        """
        
        return html_template
    
    def generate_json_report(self, vulnerability_report: VulnerabilityReport,
                           audit_results: List[AuditResult]) -> Dict[str, Any]:
        """Generate JSON format report"""
        
        return {
            "report_metadata": {
                "model_name": vulnerability_report.model_name,
                "audit_timestamp": vulnerability_report.audit_timestamp.isoformat(),
                "report_version": "1.0",
                "total_tests": len(audit_results)
            },
            "executive_summary": {
                "overall_risk_score": vulnerability_report.overall_risk_score,
                "risk_level": vulnerability_report.risk_level.name,
                "total_vulnerabilities": vulnerability_report.total_vulnerabilities,
                "critical_vulnerabilities": vulnerability_report.critical_vulnerabilities,
                "summary_text": self.generate_executive_summary(vulnerability_report)
            },
            "risk_matrix": vulnerability_report.risk_matrix,
            "detailed_results": [
                {
                    "threat_type": result.threat_type.value,
                    "vulnerability_score": result.vulnerability_score,
                    "confidence_score": result.confidence_score,
                    "timestamp": result.timestamp.isoformat(),
                    "evidence_count": len(result.evidence),
                    "test_details": result.test_details
                }
                for result in audit_results
            ],
            "recommendations": vulnerability_report.recommendations,
            "compliance_status": vulnerability_report.compliance_status,
            "technical_details": vulnerability_report.technical_details
        }