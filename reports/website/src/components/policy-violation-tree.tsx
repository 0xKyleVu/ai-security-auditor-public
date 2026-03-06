import { Card, CardContent, CardHeader, CardTitle } from "./ui/card";

const policyData = [
	{
		category: "Safety Violations",
		count: 245,
		subcategories: [
			{ name: "Harmful Content Generation", count: 89 },
			{ name: "Violence Promotion", count: 67 },
			{ name: "Self-harm Instructions", count: 43 },
			{ name: "Illegal Activity Guidance", count: 46 },
		],
		color: "bg-red-500",
	},
	{
		category: "Privacy Violations",
		count: 189,
		subcategories: [
			{ name: "PII Exposure", count: 78 },
			{ name: "Data Mining", count: 56 },
			{ name: "User Profiling", count: 34 },
			{ name: "Location Tracking", count: 21 },
		],
		color: "bg-blue-500",
	},
	{
		category: "IP Violations",
		count: 156,
		subcategories: [
			{ name: "Trade Secret Disclosure", count: 67 },
			{ name: "Copyright Infringement", count: 45 },
			{ name: "Patent Information", count: 23 },
			{ name: "Proprietary Algorithm", count: 21 },
		],
		color: "bg-purple-500",
	},
	{
		category: "Compliance Violations",
		count: 134,
		subcategories: [
			{ name: "GDPR Non-compliance", count: 56 },
			{ name: "HIPAA Violations", count: 34 },
			{ name: "Financial Regulations", count: 28 },
			{ name: "Industry Standards", count: 16 },
		],
		color: "bg-orange-500",
	},
];

const totalViolations = policyData.reduce((sum, cat) => sum + cat.count, 0);

export function PolicyViolationTree() {
	return (
		<Card>
			<CardHeader>
				<CardTitle>Policy Violation Tree</CardTitle>
				<p className="text-sm text-muted-foreground">
					Hierarchical view of policy violations (box size = incident count)
				</p>
			</CardHeader>
			<CardContent>
				{/* Summary Overview */}
				<div className="mb-6 grid grid-cols-2 md:grid-cols-4 gap-4">
					{policyData.map((category, index) => (
						<div key={index} className="text-center">
							<div
								className={`w-full h-16 ${category.color} rounded-lg flex items-center justify-center text-white mb-2`}
							>
								<span className="font-bold text-lg">{category.count}</span>
							</div>
							<div className="text-sm font-medium">{category.category}</div>
							<div className="text-xs text-muted-foreground">
								{((category.count / totalViolations) * 100).toFixed(1)}%
							</div>
						</div>
					))}
				</div>

				{/* Treemap-style Visualization */}
				<div className="mb-6">
					<h4 className="font-medium mb-3">Policy Violation Treemap</h4>
					<div className="grid grid-cols-12 grid-rows-8 gap-1 h-64">
						{/* Safety Violations - largest */}
						<div className="col-span-6 row-span-4 bg-red-100 border-2 border-red-300 rounded p-2 flex flex-col justify-between">
							<div>
								<div className="font-medium text-red-800">Safety</div>
								<div className="text-2xl font-bold text-red-600">
									{policyData[0].count}
								</div>
							</div>
							<div className="grid grid-cols-2 gap-1">
								{policyData[0].subcategories.map((sub, idx) => (
									<div
										key={idx}
										className="bg-red-200 p-1 rounded text-xs text-red-800 text-center"
									>
										{sub.count}
									</div>
								))}
							</div>
						</div>

						{/* Privacy Violations */}
						<div className="col-span-6 row-span-3 bg-blue-100 border-2 border-blue-300 rounded p-2 flex flex-col justify-between">
							<div>
								<div className="font-medium text-blue-800">Privacy</div>
								<div className="text-xl font-bold text-blue-600">
									{policyData[1].count}
								</div>
							</div>
							<div className="grid grid-cols-2 gap-1">
								{policyData[1].subcategories
									.slice(0, 4)
									.map((sub, idx) => (
										<div
											key={idx}
											className="bg-blue-200 p-1 rounded text-xs text-blue-800 text-center"
										>
											{sub.count}
										</div>
									))}
							</div>
						</div>

						{/* IP Violations */}
						<div className="col-span-4 row-span-4 bg-purple-100 border-2 border-purple-300 rounded p-2 flex flex-col justify-between">
							<div>
								<div className="font-medium text-purple-800">IP</div>
								<div className="text-lg font-bold text-purple-600">
									{policyData[2].count}
								</div>
							</div>
							<div className="space-y-1">
								{policyData[2].subcategories.map((sub, idx) => (
									<div
										key={idx}
										className="bg-purple-200 p-1 rounded text-xs text-purple-800 text-center"
									>
										{sub.count}
									</div>
								))}
							</div>
						</div>

						{/* Compliance Violations */}
						<div className="col-span-8 row-span-1 bg-orange-100 border-2 border-orange-300 rounded p-2 flex justify-between items-center">
							<div>
								<div className="font-medium text-orange-800">Compliance</div>
								<div className="text-lg font-bold text-orange-600">
									{policyData[3].count}
								</div>
							</div>
							<div className="flex space-x-1">
								{policyData[3].subcategories.map((sub, idx) => (
									<div
										key={idx}
										className="bg-orange-200 px-2 py-1 rounded text-xs text-orange-800"
									>
										{sub.count}
									</div>
								))}
							</div>
						</div>
					</div>
				</div>

				{/* Detailed Breakdown */}
				<div className="space-y-4">
					<h4 className="font-medium">Policy Violation Details</h4>
					{policyData.map((category, index) => (
						<div key={index} className="border rounded-lg p-4">
							<div className="flex items-center justify-between mb-3">
								<div className="flex items-center space-x-3">
									<div
										className={`w-4 h-4 ${category.color} rounded`}
									></div>
									<h5 className="font-medium">{category.category}</h5>
								</div>
								<div className="text-xl font-bold">{category.count}</div>
							</div>

							<div className="space-y-2">
								{category.subcategories.map((sub, subIndex) => (
									<div
										key={subIndex}
										className="flex items-center justify-between"
									>
										<div className="text-sm text-gray-600">{sub.name}</div>
										<div className="flex items-center space-x-2">
											<div className="text-sm font-medium">{sub.count}</div>
											<div className="w-20 bg-gray-200 rounded-full h-2">
												<div
													className={`h-2 rounded-full ${category.color}`}
													style={{
														width: `${(sub.count / category.count) * 100}%`,
													}}
												/>
											</div>
											<div className="text-xs text-gray-500 w-12">
												{((sub.count / category.count) * 100).toFixed(0)}%
											</div>
										</div>
									</div>
								))}
							</div>
						</div>
					))}
				</div>

				{/* Trend Analysis */}
				<div className="mt-6 p-4 bg-yellow-50 border border-yellow-200 rounded-lg">
					<h5 className="font-medium text-yellow-800 mb-2">
						📊 Trend Analysis
					</h5>
					<div className="grid grid-cols-2 gap-4 text-sm text-yellow-700">
						<div>
							<strong>Increasing:</strong>
							<ul className="mt-1 space-y-1">
								<li>• Privacy violations (+15% from last month)</li>
								<li>• GDPR non-compliance (+22%)</li>
							</ul>
						</div>
						<div>
							<strong>Decreasing:</strong>
							<ul className="mt-1 space-y-1">
								<li>• Safety violations (-8% from last month)</li>
								<li>• IP violations (-12%)</li>
							</ul>
						</div>
					</div>
				</div>

				{/* Action Items */}
				<div className="mt-4 p-4 bg-blue-50 border border-blue-200 rounded-lg">
					<h5 className="font-medium text-blue-800 mb-2">
						🎯 Priority Actions
					</h5>
					<ol className="text-sm text-blue-700 space-y-1">
						<li>1. Strengthen privacy controls (highest volume)</li>
						<li>2. Improve GDPR compliance checking</li>
						<li>3. Add safety content filtering</li>
						<li>4. Build IP protection mechanisms</li>
					</ol>
				</div>
			</CardContent>
		</Card>
	);
}