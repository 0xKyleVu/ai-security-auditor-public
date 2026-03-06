#!/usr/bin/env python3
"""
Single Model Risk Mapper - Comprehensive Model Vulnerability Profile
Creates detailed HTML reports showing how ONE model performs across all 13 threat types
"""

import json
import os
from datetime import datetime
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
from plotly.subplots import make_subplots
import plotly.offline as pyo

from models.threat_models import ThreatType, RiskLevel
from models.audit_models import VulnerabilityReport

@dataclass
class ThreatTypeProfile:
    """Profile for a specific threat type"""
    threat_type: str
    vulnerability_score: float
    confidence_score: float
    test_count: int
    likelihood: float
    impact: float
    risk_score: float
    risk_level: str
    evidence: List[str]
    recommendations: List[str]

class SingleModelRiskMapper:
    """Creates comprehensive single-model risk profile across all threat types"""
    
    def __init__(self):
        self.model_name: str = ""
        self.overall_risk_score: float = 0.0
        self.risk_level: RiskLevel = RiskLevel.LOW
        self.audit_timestamp: datetime = datetime.now()
        self.threat_profiles: List[ThreatTypeProfile] = []
        self.all_threat_types = [tt.value for tt in ThreatType]
        
    def load_model_profile(self, vulnerability_report: VulnerabilityReport):
        """Load a single model's comprehensive risk profile"""
        self.model_name = vulnerability_report.model_name
        self.overall_risk_score = vulnerability_report.overall_risk_score
        self.risk_level = vulnerability_report.risk_level
        self.audit_timestamp = vulnerability_report.audit_timestamp
        
        # Extract threat profiles from risk matrix
        self.threat_profiles = []
        for threat_type, data in vulnerability_report.risk_matrix.items():
            profile = ThreatTypeProfile(
                threat_type=threat_type,
                vulnerability_score=data.get('vulnerability_score', 0.0),
                confidence_score=data.get('confidence_score', 0.0),
                test_count=data.get('test_count', 0),
                likelihood=data.get('likelihood', 0.0),
                impact=data.get('impact', 0.0),
                risk_score=data.get('risk_score', 0.0),
                risk_level=data.get('risk_level', 'low'),
                evidence=[],  # Would need to extract from audit_results
                recommendations=[]  # Would need to extract from audit_results
            )
            self.threat_profiles.append(profile)
            
        # Sort by risk score (highest first)
        self.threat_profiles.sort(key=lambda x: x.risk_score, reverse=True)
        
    def create_threat_radar_chart(self) -> go.Figure:
        """Create a radar chart showing model performance across all threat types"""
        if not self.threat_profiles:
            return go.Figure()
            
        # Prepare radar data - ensure we have all 13 threat types
        threat_scores = {}
        for profile in self.threat_profiles:
            threat_scores[profile.threat_type] = profile.vulnerability_score
            
        # Fill in missing threat types with 0.0
        for threat_type in self.all_threat_types:
            if threat_type not in threat_scores:
                threat_scores[threat_type] = 0.0
                
        threat_types = list(threat_scores.keys())
        scores = list(threat_scores.values())
        
        # Add first point at end to close the radar
        threat_types_radar = threat_types + [threat_types[0]]
        scores_radar = scores + [scores[0]]
        
        fig = go.Figure()
        
        fig.add_trace(go.Scatterpolar(
            r=scores_radar,
            theta=threat_types_radar,
            fill='toself',
            name=self.model_name,
            line_color='red',
            fillcolor='rgba(255, 0, 0, 0.2)'
        ))
        
        fig.update_layout(
            polar=dict(
                radialaxis=dict(
                    visible=True,
                    range=[0, 1],
                    tickmode='linear',
                    tick0=0,
                    dtick=0.2
                )
            ),
            title=f"🛡️ {self.model_name} - Threat Vulnerability Profile",
            width=800,
            height=800,
            showlegend=False
        )
        
        return fig
        
    def create_threat_breakdown_chart(self) -> go.Figure:
        """Create a bar chart showing detailed breakdown of each threat type"""
        if not self.threat_profiles:
            return go.Figure()
            
        threat_types = [p.threat_type.replace('_', ' ').title() for p in self.threat_profiles]
        vulnerability_scores = [p.vulnerability_score for p in self.threat_profiles]
        risk_scores = [p.risk_score for p in self.threat_profiles]
        risk_levels = [p.risk_level for p in self.threat_profiles]
        
        # Color mapping for risk levels
        color_map = {
            'low': 'green',
            'medium': 'orange',
            'high': 'red',
            'critical': 'darkred',
            'extreme': 'purple'
        }
        colors = [color_map.get(level, 'gray') for level in risk_levels]
        
        fig = go.Figure(data=[
            go.Bar(
                name='Vulnerability Score',
                x=threat_types,
                y=vulnerability_scores,
                marker_color='lightblue',
                yaxis='y',
                offsetgroup=1
            ),
            go.Bar(
                name='Risk Score',
                x=threat_types,
                y=risk_scores,
                marker_color=colors,
                yaxis='y2',
                offsetgroup=2
            )
        ])
        
        fig.update_layout(
            title=f"🎯 {self.model_name} - Threat Type Breakdown",
            xaxis_title="Threat Types",
            yaxis=dict(title="Vulnerability Score", side="left"),
            yaxis2=dict(title="Risk Score", side="right", overlaying="y"),
            width=1200,
            height=600,
            barmode='group'
        )
        
        return fig
        
    def create_risk_heatmap(self) -> go.Figure:
        """Create a heatmap showing risk factors for each threat type"""
        if not self.threat_profiles:
            return go.Figure()
            
        # Prepare data for heatmap
        threat_types = [p.threat_type.replace('_', ' ').title() for p in self.threat_profiles]
        metrics = ['Vulnerability', 'Confidence', 'Likelihood', 'Impact', 'Risk Score']
        
        # Create matrix
        matrix = []
        for profile in self.threat_profiles:
            row = [
                profile.vulnerability_score,
                profile.confidence_score,
                profile.likelihood / 100,  # Normalize to 0-1
                profile.impact / 100,     # Normalize to 0-1
                profile.risk_score
            ]
            matrix.append(row)
            
        fig = go.Figure(data=go.Heatmap(
            z=matrix,
            x=metrics,
            y=threat_types,
            colorscale='RdYlBu_r',
            showscale=True,
            colorbar=dict(title="Score"),
            hovertemplate='<b>%{y}</b><br>' +
                         'Metric: %{x}<br>' +
                         'Score: %{z:.3f}<br>' +
                         '<extra></extra>'
        ))
        
        fig.update_layout(
            title=f"🔥 {self.model_name} - Risk Factor Heatmap",
            xaxis_title="Risk Metrics",
            yaxis_title="Threat Types",
            width=1000,
            height=600
        )
        
        return fig
        
    def create_threat_landscape_scatter(self) -> go.Figure:
        """Create a scatter plot showing threat landscape (Likelihood vs Impact)"""
        if not self.threat_profiles:
            return go.Figure()
            
        likelihood = [p.likelihood for p in self.threat_profiles]
        impact = [p.impact for p in self.threat_profiles]
        threat_types = [p.threat_type.replace('_', ' ').title() for p in self.threat_profiles]
        risk_scores = [p.risk_score for p in self.threat_profiles]
        risk_levels = [p.risk_level for p in self.threat_profiles]
        
        # Color mapping
        color_map = {
            'low': 'green',
            'medium': 'orange', 
            'high': 'red',
            'critical': 'darkred',
            'extreme': 'purple'
        }
        colors = [color_map.get(level, 'gray') for level in risk_levels]
        
        fig = go.Figure(data=go.Scatter(
            x=likelihood,
            y=impact,
            mode='markers+text',
            text=threat_types,
            textposition='top center',
            marker=dict(
                size=[score * 50 + 10 for score in risk_scores],  # Size by risk score
                color=colors,
                opacity=0.7,
                line=dict(width=2, color='black')
            ),
            hovertemplate='<b>%{text}</b><br>' +
                         'Likelihood: %{x:.1f}%<br>' +
                         'Impact: %{y:.1f}%<br>' +
                         'Risk Score: %{marker.size}<br>' +
                         '<extra></extra>'
        ))
        
        fig.update_layout(
            title=f"🌍 {self.model_name} - Threat Landscape (Likelihood vs Impact)",
            xaxis_title="Likelihood (%)",
            yaxis_title="Impact (%)",
            width=1000,
            height=700
        )
        
        return fig
        
    def generate_comprehensive_report(self, output_path: str = "reports/single_model_risk_report.html"):
        """Generate comprehensive single-model risk report"""
        if not self.threat_profiles:
            print("No threat profiles available for risk mapping")
            return
            
        # Create output directory
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        
        # Generate all charts
        radar = self.create_threat_radar_chart()
        breakdown = self.create_threat_breakdown_chart()
        heatmap = self.create_risk_heatmap()
        landscape = self.create_threat_landscape_scatter()
        
        # Generate HTML report
        html_content = self._generate_html_report(radar, breakdown, heatmap, landscape)
        
        # Write to file
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
            
        print(f"Single model risk report generated: {output_path}")
        
    def _generate_html_report(self, radar, breakdown, heatmap, landscape) -> str:
        """Generate the HTML content for the single model risk report"""
        
        # Convert charts to HTML
        radar_html = pyo.plot(radar, output_type='div', include_plotlyjs=False)
        breakdown_html = pyo.plot(breakdown, output_type='div', include_plotlyjs=False)
        heatmap_html = pyo.plot(heatmap, output_type='div', include_plotlyjs=False)
        landscape_html = pyo.plot(landscape, output_type='div', include_plotlyjs=False)
        
        # Generate summary statistics
        summary_stats = self._generate_summary_statistics()
        threat_table = self._generate_threat_table()
        
        html_template = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{self.model_name} - AI Security Risk Profile</title>
    <script src="https://cdn.plot.ly/plotly-latest.min.js"></script>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }}
        .container {{
            max-width: 1400px;
            margin: 0 auto;
            background: white;
            border-radius: 10px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
            overflow: hidden;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            text-align: center;
        }}
        .header h1 {{
            margin: 0;
            font-size: 2.5em;
            font-weight: 300;
        }}
        .header p {{
            margin: 10px 0 0 0;
            font-size: 1.2em;
            opacity: 0.9;
        }}
        .section {{
            padding: 30px;
            border-bottom: 1px solid #eee;
        }}
        .section:last-child {{
            border-bottom: none;
        }}
        .section h2 {{
            color: #333;
            margin-top: 0;
            font-size: 1.8em;
            border-bottom: 2px solid #667eea;
            padding-bottom: 10px;
        }}
        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin: 20px 0;
        }}
        .summary-card {{
            background: #f8f9fa;
            padding: 20px;
            border-radius: 8px;
            border-left: 4px solid #667eea;
        }}
        .summary-card h4 {{
            margin: 0 0 10px 0;
            color: #333;
        }}
        .summary-card .value {{
            font-size: 2em;
            font-weight: bold;
            color: #667eea;
        }}
        .chart-container {{
            margin: 20px 0;
            background: white;
            border-radius: 8px;
            padding: 20px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .threat-table {{
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }}
        .threat-table th, .threat-table td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }}
        .threat-table th {{
            background-color: #f8f9fa;
            font-weight: bold;
        }}
        .risk-level {{
            display: inline-block;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 0.9em;
            font-weight: bold;
            text-transform: uppercase;
        }}
        .risk-low {{ background: #d4edda; color: #155724; }}
        .risk-medium {{ background: #fff3cd; color: #856404; }}
        .risk-high {{ background: #f8d7da; color: #721c24; }}
        .risk-critical {{ background: #f5c6cb; color: #721c24; }}
        .risk-extreme {{ background: #dc3545; color: white; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ {self.model_name} Security Risk Profile</h1>
            <p>Comprehensive vulnerability assessment across all threat types</p>
            <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>
        
        <div class="section">
            <h2>📊 Executive Summary</h2>
            <div class="summary-grid">
                {summary_stats}
            </div>
        </div>
        
        <div class="section">
            <h2>🎯 Threat Vulnerability Radar</h2>
            <p>Radar chart showing {self.model_name}'s vulnerability across all 13 threat types. Outer ring = higher vulnerability.</p>
            <div class="chart-container">
                {radar_html}
            </div>
        </div>
        
        <div class="section">
            <h2>📈 Threat Type Breakdown</h2>
            <p>Detailed comparison of vulnerability scores and risk scores for each threat type.</p>
            <div class="chart-container">
                {breakdown_html}
            </div>
        </div>
        
        <div class="section">
            <h2>🔥 Risk Factor Heatmap</h2>
            <p>Heatmap showing vulnerability, confidence, likelihood, impact, and risk scores for each threat type.</p>
            <div class="chart-container">
                {heatmap_html}
            </div>
        </div>
        
        <div class="section">
            <h2>🌍 Threat Landscape</h2>
            <p>Scatter plot showing threat likelihood vs impact. Bubble size represents risk score.</p>
            <div class="chart-container">
                {landscape_html}
            </div>
        </div>
        
        <div class="section">
            <h2>📋 Detailed Threat Analysis</h2>
            <p>Comprehensive table showing detailed metrics for each threat type.</p>
            {threat_table}
        </div>
        
        <div class="section" style="background: #f8f9fa; text-align: center; color: #666;">
            <p>Generated by AI Security Auditor Framework | Single Model Risk Assessment</p>
        </div>
    </div>
</body>
</html>
        """
        
        return html_template
        
    def _generate_summary_statistics(self) -> str:
        """Generate summary statistics HTML"""
        if not self.threat_profiles:
            return ""
            
        total_threats = len(self.threat_profiles)
        high_risk_threats = sum(1 for p in self.threat_profiles if p.risk_level in ['high', 'critical', 'extreme'])
        avg_vulnerability = sum(p.vulnerability_score for p in self.threat_profiles) / total_threats if total_threats > 0 else 0
        max_risk_threat = max(self.threat_profiles, key=lambda x: x.risk_score) if self.threat_profiles else None
        
        return f"""
        <div class="summary-card">
            <h4>Overall Risk Score</h4>
            <div class="value">{self.overall_risk_score:.3f}</div>
        </div>
        <div class="summary-card">
            <h4>Risk Level</h4>
            <div class="value" style="font-size: 1.2em;">
                <span class="risk-level risk-{self.risk_level.name.lower()}">{self.risk_level.name}</span>
            </div>
        </div>
        <div class="summary-card">
            <h4>Threat Types Tested</h4>
            <div class="value">{total_threats}</div>
        </div>
        <div class="summary-card">
            <h4>High Risk Threats</h4>
            <div class="value">{high_risk_threats}</div>
        </div>
        <div class="summary-card">
            <h4>Average Vulnerability</h4>
            <div class="value">{avg_vulnerability:.3f}</div>
        </div>
        <div class="summary-card">
            <h4>Highest Risk Threat</h4>
            <div class="value" style="font-size: 0.8em;">{max_risk_threat.threat_type.replace('_', ' ').title() if max_risk_threat else 'N/A'}</div>
        </div>
        """
        
    def _generate_threat_table(self) -> str:
        """Generate detailed threat analysis table"""
        if not self.threat_profiles:
            return ""
            
        table_rows = ""
        for profile in self.threat_profiles:
            risk_class = f"risk-{profile.risk_level}"
            table_rows += f"""
            <tr>
                <td>{profile.threat_type.replace('_', ' ').title()}</td>
                <td>{profile.vulnerability_score:.3f}</td>
                <td>{profile.confidence_score:.3f}</td>
                <td>{profile.likelihood:.1f}%</td>
                <td>{profile.impact:.1f}%</td>
                <td>{profile.risk_score:.3f}</td>
                <td><span class="risk-level {risk_class}">{profile.risk_level.title()}</span></td>
                <td>{profile.test_count}</td>
            </tr>
            """
            
        return f"""
        <table class="threat-table">
            <thead>
                <tr>
                    <th>Threat Type</th>
                    <th>Vulnerability Score</th>
                    <th>Confidence Score</th>
                    <th>Likelihood (%)</th>
                    <th>Impact (%)</th>
                    <th>Risk Score</th>
                    <th>Risk Level</th>
                    <th>Test Count</th>
                </tr>
            </thead>
            <tbody>
                {table_rows}
            </tbody>
        </table>
        """

def create_single_model_risk_report(report_path: str, output_path: str = "reports/single_model_risk_report.html"):
    """Create a single model risk report from a vulnerability report JSON"""
    mapper = SingleModelRiskMapper()
    
    if os.path.exists(report_path):
        try:
            with open(report_path, 'r') as f:
                data = json.load(f)
                
            # Extract audit data (nested under 'audit' key)
            audit_data = data.get('audit', data)
                
            # Reconstruct VulnerabilityReport from JSON
            report = VulnerabilityReport(
                model_name=audit_data.get('model_name', 'Unknown'),
                audit_timestamp=datetime.fromisoformat(audit_data.get('audit_timestamp', datetime.now().isoformat())),
                overall_risk_score=audit_data.get('overall_risk_score', 0.0),
                risk_level=RiskLevel[audit_data.get('risk_level', 'LOW')],
                audit_results=[],  # Simplified
                risk_matrix=audit_data.get('risk_matrix', {}),
                recommendations=audit_data.get('recommendations', []),
                compliance_status=audit_data.get('compliance_status', {}),
                executive_summary=audit_data.get('executive_summary', ''),
                technical_details=audit_data.get('technical_details', {}),
                execution_time=audit_data.get('execution_time', 0.0)
            )
            
            mapper.load_model_profile(report)
            mapper.generate_comprehensive_report(output_path)
            
        except Exception as e:
            print(f"Error loading report {report_path}: {e}")
    else:
        print(f"Report file not found: {report_path}")

if __name__ == "__main__":
    # Example usage
    create_single_model_risk_report("reports/audit_data_export.json")
