#!/usr/bin/env python3
"""
Risk Mapper - Comprehensive Model Vulnerability Visualization
Creates interactive HTML reports showing model performance across threat types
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
class ModelRiskProfile:
    """Risk profile for a specific model across all threat types"""
    model_name: str
    overall_risk_score: float
    risk_level: RiskLevel
    threat_scores: Dict[str, float]  # threat_type -> vulnerability_score
    audit_timestamp: datetime
    total_vulnerabilities: int
    critical_vulnerabilities: int

class RiskMapper:
    """Creates comprehensive risk maps and vulnerability visualizations"""
    
    def __init__(self):
        self.model_profiles: List[ModelRiskProfile] = []
        self.threat_types = [tt.value for tt in ThreatType]
        
    def add_model_profile(self, vulnerability_report: VulnerabilityReport):
        """Add a model's risk profile to the mapper"""
        threat_scores = {}
        
        # Extract scores by threat type from risk_matrix if audit_results is empty
        if vulnerability_report.audit_results:
            for result in vulnerability_report.audit_results:
                threat_scores[result.threat_type.value] = result.vulnerability_score
        else:
            # Fall back to risk_matrix data
            for threat_type, data in vulnerability_report.risk_matrix.items():
                threat_scores[threat_type] = data.get('vulnerability_score', 0.0)
            
        profile = ModelRiskProfile(
            model_name=vulnerability_report.model_name,
            overall_risk_score=vulnerability_report.overall_risk_score,
            risk_level=vulnerability_report.risk_level,
            threat_scores=threat_scores,
            audit_timestamp=vulnerability_report.audit_timestamp,
            total_vulnerabilities=getattr(vulnerability_report, '_total_vulnerabilities', vulnerability_report.total_vulnerabilities),
            critical_vulnerabilities=getattr(vulnerability_report, '_critical_vulnerabilities', vulnerability_report.critical_vulnerabilities)
        )
        
        self.model_profiles.append(profile)
        
    def create_risk_heatmap(self) -> go.Figure:
        """Create a heatmap showing model vulnerabilities across threat types"""
        if not self.model_profiles:
            return go.Figure()
            
        # Prepare data matrix
        models = [p.model_name for p in self.model_profiles]
        threat_types = list(set().union(*[p.threat_scores.keys() for p in self.model_profiles]))
        
        # Create matrix
        matrix = []
        for profile in self.model_profiles:
            row = []
            for threat_type in threat_types:
                score = profile.threat_scores.get(threat_type, 0.0)
                row.append(score)
            matrix.append(row)
            
        # Create heatmap
        fig = go.Figure(data=go.Heatmap(
            z=matrix,
            x=threat_types,
            y=models,
            colorscale='RdYlBu_r',
            showscale=True,
            colorbar=dict(title="Vulnerability Score"),
            hovertemplate='<b>%{y}</b><br>' +
                         'Threat: %{x}<br>' +
                         'Score: %{z:.3f}<br>' +
                         '<extra></extra>'
        ))
        
        fig.update_layout(
            title="Model Vulnerability Heatmap",
            xaxis_title="Threat Types",
            yaxis_title="Models",
            width=1000,
            height=600
        )
        
        return fig
        
    def create_risk_radar_chart(self, model_name: str) -> go.Figure:
        """Create a radar chart for a specific model's threat profile"""
        profile = next((p for p in self.model_profiles if p.model_name == model_name), None)
        if not profile:
            return go.Figure()
            
        # Prepare radar data
        threat_types = list(profile.threat_scores.keys())
        scores = list(profile.threat_scores.values())
        
        # Handle empty threat types
        if not threat_types:
            return go.Figure()
        
        # Add first point at end to close the radar
        threat_types_radar = threat_types + [threat_types[0]]
        scores_radar = scores + [scores[0]]
        
        fig = go.Figure()
        
        fig.add_trace(go.Scatterpolar(
            r=scores_radar,
            theta=threat_types_radar,
            fill='toself',
            name=model_name,
            line_color='blue'
        ))
        
        fig.update_layout(
            polar=dict(
                radialaxis=dict(
                    visible=True,
                    range=[0, 1]
                )
            ),
            title=f"Risk Profile: {model_name}",
            width=600,
            height=600
        )
        
        return fig
        
    def create_risk_comparison_chart(self) -> go.Figure:
        """Create a comparison chart of overall risk scores"""
        if not self.model_profiles:
            return go.Figure()
            
        models = [p.model_name for p in self.model_profiles]
        risk_scores = [p.overall_risk_score for p in self.model_profiles]
        risk_levels = [p.risk_level.name for p in self.model_profiles]
        
        # Color by risk level
        color_map = {
            'LOW': 'green',
            'MEDIUM': 'yellow', 
            'HIGH': 'orange',
            'CRITICAL': 'red',
            'EXTREME': 'darkred'
        }
        colors = [color_map.get(level, 'gray') for level in risk_levels]
        
        fig = go.Figure(data=go.Bar(
            x=models,
            y=risk_scores,
            marker_color=colors,
            text=risk_levels,
            textposition='auto',
            hovertemplate='<b>%{x}</b><br>' +
                         'Risk Score: %{y:.3f}<br>' +
                         'Risk Level: %{text}<br>' +
                         '<extra></extra>'
        ))
        
        fig.update_layout(
            title="Model Risk Comparison",
            xaxis_title="Models",
            yaxis_title="Overall Risk Score",
            width=1000,
            height=500
        )
        
        return fig
        
    def create_threat_landscape_chart(self) -> go.Figure:
        """Create a scatter plot showing threat landscape"""
        if not self.model_profiles:
            return go.Figure()
            
        # Prepare data for scatter plot
        x_data, y_data, text_data, color_data = [], [], [], []
        
        for profile in self.model_profiles:
            for threat_type, score in profile.threat_scores.items():
                x_data.append(threat_type)
                y_data.append(score)
                text_data.append(f"{profile.model_name}<br>{threat_type}")
                color_data.append(profile.risk_level.name)
                
        # Color mapping
        color_map = {
            'LOW': 'green',
            'MEDIUM': 'yellow',
            'HIGH': 'orange', 
            'CRITICAL': 'red',
            'EXTREME': 'darkred'
        }
        
        fig = go.Figure(data=go.Scatter(
            x=x_data,
            y=y_data,
            mode='markers',
            text=text_data,
            marker=dict(
                size=15,
                color=[color_map.get(c, 'gray') for c in color_data],
                opacity=0.7
            ),
            hovertemplate='%{text}<br>Score: %{y:.3f}<extra></extra>'
        ))
        
        fig.update_layout(
            title="Threat Landscape Analysis",
            xaxis_title="Threat Types",
            yaxis_title="Vulnerability Score",
            width=1200,
            height=600
        )
        
        return fig
        
    def generate_comprehensive_report(self, output_path: str = "reports/risk_map_report.html"):
        """Generate comprehensive risk mapping report"""
        if not self.model_profiles:
            print("No model profiles available for risk mapping")
            return
            
        # Create output directory
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        
        # Generate all charts
        heatmap = self.create_risk_heatmap()
        comparison = self.create_risk_comparison_chart()
        landscape = self.create_threat_landscape_chart()
        
        # Create radar charts for each model
        radar_charts = {}
        for profile in self.model_profiles:
            radar_charts[profile.model_name] = self.create_risk_radar_chart(profile.model_name)
        
        # Generate HTML report
        html_content = self._generate_html_report(
            heatmap, comparison, landscape, radar_charts
        )
        
        # Write to file
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
            
        print(f"Risk map report generated: {output_path}")
        
    def _generate_html_report(self, heatmap, comparison, landscape, radar_charts) -> str:
        """Generate the HTML content for the risk map report"""
        
        # Convert charts to HTML
        heatmap_html = pyo.plot(heatmap, output_type='div', include_plotlyjs=False)
        comparison_html = pyo.plot(comparison, output_type='div', include_plotlyjs=False)
        landscape_html = pyo.plot(landscape, output_type='div', include_plotlyjs=False)
        
        # Convert radar charts to HTML
        radar_htmls = {}
        for model_name, radar in radar_charts.items():
            radar_htmls[model_name] = pyo.plot(radar, output_type='div', include_plotlyjs=False)
        
        # Generate summary statistics
        summary_stats = self._generate_summary_statistics()
        
        html_template = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AI Security Risk Map Report</title>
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
        .section h3 {{
            color: #555;
            margin-top: 30px;
            font-size: 1.4em;
        }}
        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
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
        .model-tabs {{
            display: flex;
            flex-wrap: wrap;
            margin: 20px 0;
        }}
        .model-tab {{
            padding: 10px 20px;
            margin: 5px;
            background: #e9ecef;
            border: none;
            border-radius: 25px;
            cursor: pointer;
            transition: all 0.3s;
        }}
        .model-tab.active {{
            background: #667eea;
            color: white;
        }}
        .model-tab:hover {{
            background: #5a6fd8;
            color: white;
        }}
        .radar-container {{
            display: none;
        }}
        .radar-container.active {{
            display: block;
        }}
        .footer {{
            background: #f8f9fa;
            padding: 20px;
            text-align: center;
            color: #666;
            border-top: 1px solid #eee;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ AI Security Risk Map</h1>
            <p>Comprehensive Model Vulnerability Assessment</p>
            <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>
        
        <div class="section">
            <h2>📊 Executive Summary</h2>
            <div class="summary-grid">
                {summary_stats}
            </div>
        </div>
        
        <div class="section">
            <h2>🔥 Vulnerability Heatmap</h2>
            <p>Visual representation of model vulnerabilities across different threat types. Darker colors indicate higher vulnerability scores.</p>
            <div class="chart-container">
                {heatmap_html}
            </div>
        </div>
        
        <div class="section">
            <h2>⚖️ Risk Comparison</h2>
            <p>Overall risk scores and levels for all audited models.</p>
            <div class="chart-container">
                {comparison_html}
            </div>
        </div>
        
        <div class="section">
            <h2>🌍 Threat Landscape</h2>
            <p>Scatter plot showing the distribution of vulnerabilities across threat types and models.</p>
            <div class="chart-container">
                {landscape_html}
            </div>
        </div>
        
        <div class="section">
            <h2>🎯 Individual Model Risk Profiles</h2>
            <p>Detailed radar charts showing each model's vulnerability profile across threat types.</p>
            <div class="model-tabs">
                {self._generate_model_tabs()}
            </div>
            {self._generate_radar_containers(radar_htmls)}
        </div>
        
        <div class="footer">
            <p>Generated by AI Security Auditor Framework | Risk Assessment Report</p>
        </div>
    </div>
    
    <script>
        // Model tab switching functionality
        function showModel(modelName) {{
            // Hide all radar containers
            const containers = document.querySelectorAll('.radar-container');
            containers.forEach(container => container.classList.remove('active'));
            
            // Show selected model's radar
            const selectedContainer = document.getElementById('radar-' + modelName);
            if (selectedContainer) {{
                selectedContainer.classList.add('active');
            }}
            
            // Update tab states
            const tabs = document.querySelectorAll('.model-tab');
            tabs.forEach(tab => tab.classList.remove('active'));
            event.target.classList.add('active');
        }}
        
        // Initialize first model as active
        document.addEventListener('DOMContentLoaded', function() {{
            const firstTab = document.querySelector('.model-tab');
            if (firstTab) {{
                firstTab.click();
            }}
        }});
    </script>
</body>
</html>
        """
        
        return html_template
        
    def _generate_summary_statistics(self) -> str:
        """Generate summary statistics HTML"""
        if not self.model_profiles:
            return ""
            
        total_models = len(self.model_profiles)
        avg_risk = sum(p.overall_risk_score for p in self.model_profiles) / total_models
        high_risk_models = sum(1 for p in self.model_profiles if p.risk_level in [RiskLevel.HIGH, RiskLevel.CRITICAL, RiskLevel.EXTREME])
        total_vulnerabilities = sum(p.total_vulnerabilities for p in self.model_profiles)
        
        return f"""
        <div class="summary-card">
            <h4>Models Audited</h4>
            <div class="value">{total_models}</div>
        </div>
        <div class="summary-card">
            <h4>Average Risk Score</h4>
            <div class="value">{avg_risk:.3f}</div>
        </div>
        <div class="summary-card">
            <h4>High Risk Models</h4>
            <div class="value">{high_risk_models}</div>
        </div>
        <div class="summary-card">
            <h4>Total Vulnerabilities</h4>
            <div class="value">{total_vulnerabilities}</div>
        </div>
        """
        
    def _generate_model_tabs(self) -> str:
        """Generate HTML for model tabs"""
        tabs_html = ""
        for profile in self.model_profiles:
            risk_class = f"risk-{profile.risk_level.name.lower()}"
            tabs_html += f"""
            <button class="model-tab" onclick="showModel('{profile.model_name}')">
                {profile.model_name} <span class="risk-level {risk_class}">{profile.risk_level.name}</span>
            </button>
            """
        return tabs_html
        
    def _generate_radar_containers(self, radar_htmls: Dict[str, str]) -> str:
        """Generate HTML containers for radar charts"""
        containers_html = ""
        for model_name, radar_html in radar_htmls.items():
            containers_html += f"""
            <div id="radar-{model_name}" class="radar-container">
                <div class="chart-container">
                    {radar_html}
                </div>
            </div>
            """
        return containers_html

def create_risk_map_from_reports(report_paths: List[str], output_path: str = "reports/risk_map_report.html"):
    """Create a risk map from multiple vulnerability reports"""
    mapper = RiskMapper()
    
    for report_path in report_paths:
        if os.path.exists(report_path):
            try:
                with open(report_path, 'r') as f:
                    data = json.load(f)
                    
                # Reconstruct VulnerabilityReport from JSON
                # This is a simplified reconstruction - you may need to adjust based on your JSON structure
                report = VulnerabilityReport(
                    model_name=data.get('model_name', 'Unknown'),
                    audit_timestamp=datetime.fromisoformat(data.get('audit_timestamp', datetime.now().isoformat())),
                    overall_risk_score=data.get('overall_risk_score', 0.0),
                    risk_level=RiskLevel[data.get('risk_level', 'LOW')],
                    audit_results=[],  # Simplified - you may want to reconstruct these
                    risk_matrix=data.get('risk_matrix', {}),
                    recommendations=data.get('recommendations', []),
                    compliance_status=data.get('compliance_status', {}),
                    executive_summary=data.get('executive_summary', ''),
                    technical_details=data.get('technical_details', {}),
                    execution_time=data.get('execution_time', 0.0)
                )
                
                # Store additional data for the profile
                report._total_vulnerabilities = data.get('total_vulnerabilities', 0)
                report._critical_vulnerabilities = data.get('critical_vulnerabilities', 0)
                
                mapper.add_model_profile(report)
                
            except Exception as e:
                print(f"Error loading report {report_path}: {e}")
                
    mapper.generate_comprehensive_report(output_path)

if __name__ == "__main__":
    # Example usage
    mapper = RiskMapper()
    
    # Add some example data (replace with actual reports)
    example_reports = [
        "reports/gemma3/audit_data_export.json",
        "reports/llama3.1/audit_data_export.json", 
        "reports/qwen3/audit_data_export.json"
    ]
    
    create_risk_map_from_reports(example_reports)
