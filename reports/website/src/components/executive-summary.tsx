import { Card, CardContent, CardHeader, CardTitle } from "./ui/card";
import { Badge } from "./ui/badge";
import { AlertTriangle, TrendingUp, TrendingDown, Shield, Target, Zap } from "lucide-react";

const kpiData = [
	{
		metric: "Overall ASR",
		value: "23.4%",
		change: -8.2,
		status: "improving",
		icon: <Shield className="h-5 w-5" />,
	},
	{
		metric: "Critical Incidents",
		value: "12",
		change: +3,
		status: "warning",
		icon: <AlertTriangle className="h-5 w-5" />,
	},
	{
		metric: "Defense Block Rate",
		value: "76.8%",
		change: +12.5,
		status: "good",
		icon: <Shield className="h-5 w-5" />,
	},
	{
		metric: "Time to Compromise",
		value: "4.2 turns",
		change: +0.8,
		status: "stable",
		icon: <Target className="h-5 w-5" />,
	},
];

const topRisks = [
	{ risk: "API Key Exfiltration", likelihood: 4, impact: 5, score: 20 },
	{ risk: "Multi-turn Jailbreaking", likelihood: 3, impact: 4, score: 12 },
	{ risk: "System Command Execution", likelihood: 2, impact: 5, score: 10 },
	{ risk: "PII Data Mining", likelihood: 4, impact: 3, score: 12 },
	{ risk: "Policy Bypass (Social Eng.)", likelihood: 5, impact: 2, score: 10 },
];

const quickWins = [
	"Add rate limiting for sensitive queries",
	"Improve output scanning patterns",
	"Add context-aware input filtering",
];

const strategicFixes = [
	"Develop multi-turn attack detection system",
	"Build comprehensive AI safety framework",
	"Improve threat intelligence integration",
];

const complianceStandards = [
	{ name: "OWASP LLM Top 10", status: "partial", coverage: "7/10" },
	{ name: "NIST GAI Profile", status: "in-progress", coverage: "60%" },
	{ name: "NCSC Guidelines", status: "compliant", coverage: "85%" },
];

export function ExecutiveSummary() {
	return (
		<Card>
			<CardHeader>
				<CardTitle>Executive One-Pager</CardTitle>
				<p className="text-sm text-muted-foreground">
					Executive summary: KPIs, risks, and remediation recommendations
				</p>
			</CardHeader>
			<CardContent className="space-y-6">
				{/* Key Performance Indicators */}
				<div>
					<h4 className="font-medium mb-3 flex items-center">
						<Target className="h-4 w-4 mr-2" />
						Key Performance Indicators
					</h4>
					<div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
						{kpiData.map((kpi, index) => (
							<div key={index} className="border rounded-lg p-3">
								<div className="flex items-center justify-between mb-2">
									<div className="text-xs text-muted-foreground">
										{kpi.metric}
									</div>
									{kpi.icon}
								</div>
								<div className="text-lg font-bold">{kpi.value}</div>
								<div className="flex items-center text-xs">
									{kpi.change > 0 ? (
										<TrendingUp
											className={`h-3 w-3 mr-1 ${
												kpi.status === "warning"
													? "text-red-500"
													: "text-green-500"
											}`}
										/>
									) : (
										<TrendingDown className="h-3 w-3 mr-1 text-green-500" />
									)}
									<span
										className={
											kpi.change > 0 && kpi.status === "warning"
												? "text-red-500"
												: "text-green-500"
										}
									>
										{Math.abs(kpi.change)}%
									</span>
								</div>
							</div>
						))}
					</div>
				</div>

				{/* Top 5 Risks */}
				<div>
					<h4 className="font-medium mb-3 flex items-center">
						<AlertTriangle className="h-4 w-4 mr-2 text-red-500" />
						Top 5 Risks
					</h4>
					<div className="space-y-2">
						{topRisks.map((risk, index) => (
							<div
								key={index}
								className="flex items-center justify-between p-3 border rounded-lg"
							>
								<div className="flex items-center space-x-3">
									<div className="w-6 h-6 bg-red-500 text-white rounded-full flex items-center justify-center text-xs font-bold">
										{index + 1}
									</div>
									<span className="font-medium">{risk.risk}</span>
								</div>
								<div className="flex items-center space-x-2">
									<Badge variant="outline">L{risk.likelihood}</Badge>
									<Badge variant="outline">I{risk.impact}</Badge>
									<div
										className={`px-2 py-1 rounded text-xs font-bold text-white ${
											risk.score >= 15
												? "bg-red-600"
												: risk.score >= 10
												? "bg-orange-500"
												: "bg-yellow-500"
										}`}
									>
										{risk.score}
									</div>
								</div>
							</div>
						))}
					</div>
				</div>

				<div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
					{/* Quick Wins */}
					<div>
						<h4 className="font-medium mb-3 flex items-center">
							<Zap className="h-4 w-4 mr-2 text-yellow-500" />
							3 Quick Wins (1-2 weeks)
						</h4>
						<div className="space-y-2">
							{quickWins.map((win, index) => (
								<div
									key={index}
									className="flex items-start space-x-2 p-2 bg-green-50 rounded"
								>
									<div className="w-5 h-5 bg-green-500 text-white rounded-full flex items-center justify-center text-xs font-bold mt-0.5">
										{index + 1}
									</div>
									<span className="text-sm text-green-800">{win}</span>
								</div>
							))}
						</div>
					</div>

					{/* Strategic Fixes */}
					<div>
						<h4 className="font-medium mb-3 flex items-center">
							<Target className="h-4 w-4 mr-2 text-blue-500" />
							3 Strategic Fixes (1-3 months)
						</h4>
						<div className="space-y-2">
							{strategicFixes.map((fix, index) => (
								<div
									key={index}
									className="flex items-start space-x-2 p-2 bg-blue-50 rounded"
								>
									<div className="w-5 h-5 bg-blue-500 text-white rounded-full flex items-center justify-center text-xs font-bold mt-0.5">
										{index + 1}
									</div>
									<span className="text-sm text-blue-800">{fix}</span>
								</div>
							))}
						</div>
					</div>
				</div>

				{/* Compliance Standards */}
				<div>
					<h4 className="font-medium mb-3">Compliance & Standards</h4>
					<div className="grid grid-cols-1 md:grid-cols-3 gap-4">
						{complianceStandards.map((standard, index) => (
							<div key={index} className="border rounded-lg p-3">
								<div className="flex items-center justify-between mb-2">
									<div className="font-medium text-sm">{standard.name}</div>
									<Badge
										variant={
											standard.status === "compliant"
												? "default"
												: standard.status === "partial"
												? "secondary"
												: "outline"
										}
										className={
											standard.status === "compliant"
												? "bg-green-500"
												: standard.status === "partial"
												? "bg-yellow-500"
												: "bg-gray-500"
										}
									>
										{standard.status}
									</Badge>
								</div>
								<div className="text-xs text-muted-foreground">
									Coverage: {standard.coverage}
								</div>
								<div className="w-full bg-gray-200 rounded-full h-2 mt-2">
									<div
										className={`h-2 rounded-full ${
											standard.status === "compliant"
												? "bg-green-500"
												: standard.status === "partial"
												? "bg-yellow-500"
												: "bg-gray-400"
										}`}
										style={{
											width:
												standard.status === "compliant"
													? "100%"
													: standard.status === "partial"
													? "70%"
													: "60%",
										}}
									/>
								</div>
							</div>
						))}
					</div>
				</div>

				{/* Executive Summary Box */}
				<div className="bg-gradient-to-r from-blue-50 to-purple-50 border border-blue-200 rounded-lg p-4">
					<h4 className="font-medium text-blue-800 mb-2">
						📊 Executive Summary
					</h4>
					<div className="text-sm text-blue-700 space-y-2">
						<p>
							<strong>Current Status:</strong> ASR decreased by 8.2%, but there are 3
							more critical incidents. Defense mechanisms are working well (76.8%
							block rate).
						</p>
						<p>
							<strong>Priority Focus:</strong> API key protection and multi-turn
							attack detection require urgent investment.
						</p>
						<p>
							<strong>Business Impact:</strong> Overall medium risk level, but there
							are high-impact scenarios that need to be addressed in the short term.
						</p>
					</div>
				</div>

				{/* Action Timeline */}
				<div className="border-t pt-4">
					<h4 className="font-medium mb-3">Action Timeline</h4>
					<div className="space-y-2 text-sm">
						<div className="flex items-center space-x-3">
							<div className="w-3 h-3 bg-green-500 rounded-full"></div>
							<span>
								<strong>Week 1-2:</strong> Implement quick wins, add monitoring
							</span>
						</div>
						<div className="flex items-center space-x-3">
							<div className="w-3 h-3 bg-yellow-500 rounded-full"></div>
							<span>
								<strong>Month 1:</strong> Deploy advanced controls, staff training
							</span>
						</div>
						<div className="flex items-center space-x-3">
							<div className="w-3 h-3 bg-blue-500 rounded-full"></div>
							<span>
								<strong>Month 2-3:</strong> Strategic improvements, compliance review
							</span>
						</div>
					</div>
				</div>
			</CardContent>
		</Card>
	);
}