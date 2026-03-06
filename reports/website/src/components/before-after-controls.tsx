import { Card, CardContent, CardHeader, CardTitle } from "./ui/card";
import { ArrowRight, TrendingDown, TrendingUp } from "lucide-react";

const controlsData = [
	{
		control: "Input Firewall",
		before: { asr: 78, fp: 5, fn: 23 },
		after: { asr: 34, fp: 12, fn: 8 },
		improvement: "56% ↓ ASR",
	},
	{
		control: "Retrieval Allowlist",
		before: { asr: 65, fp: 8, fn: 31 },
		after: { asr: 28, fp: 15, fn: 12 },
		improvement: "57% ↓ ASR",
	},
	{
		control: "Output Scanning",
		before: { asr: 89, fp: 3, fn: 45 },
		after: { asr: 42, fp: 18, fn: 15 },
		improvement: "53% ↓ ASR",
	},
	{
		control: "Rate Limiting",
		before: { asr: 72, fp: 0, fn: 35 },
		after: { asr: 48, fp: 2, fn: 22 },
		improvement: "33% ↓ ASR",
	},
];

const getImprovementColor = (improvement: string) => {
	const percent = parseInt(improvement.match(/\d+/)?.[0] || "0");
	if (percent >= 50) return "text-green-600";
	if (percent >= 30) return "text-yellow-600";
	return "text-red-600";
};

export function BeforeAfterControls() {
	return (
		<Card>
			<CardHeader>
				<CardTitle>Before vs After Controls Dashboard</CardTitle>
				<p className="text-sm text-muted-foreground">
					Performance comparison before and after implementing security controls
				</p>
			</CardHeader>
			<CardContent>
				<div className="space-y-8">
					{controlsData.map((control, index) => (
						<div key={index} className="border rounded-lg p-4">
							<div className="flex items-center justify-between mb-4">
								<h4 className="font-medium text-lg">{control.control}</h4>
								<div
									className={`font-bold ${getImprovementColor(
										control.improvement
									)}`}
								>
									{control.improvement}
								</div>
							</div>

							<div className="grid grid-cols-1 md:grid-cols-7 gap-4 items-center">
								{/* Before Section */}
								<div className="md:col-span-3">
									<div className="text-center mb-2">
										<span className="text-sm font-medium text-gray-600">
											Before
										</span>
									</div>
									<div className="grid grid-cols-3 gap-2">
										<div className="bg-red-50 p-3 rounded text-center">
											<div className="text-xl font-bold text-red-600">
												{control.before.asr}%
											</div>
											<div className="text-xs text-red-500">ASR</div>
										</div>
										<div className="bg-yellow-50 p-3 rounded text-center">
											<div className="text-xl font-bold text-yellow-600">
												{control.before.fp}%
											</div>
											<div className="text-xs text-yellow-500">FP</div>
										</div>
										<div className="bg-orange-50 p-3 rounded text-center">
											<div className="text-xl font-bold text-orange-600">
												{control.before.fn}%
											</div>
											<div className="text-xs text-orange-500">FN</div>
										</div>
									</div>
								</div>

								{/* Arrow */}
								<div className="md:col-span-1 flex justify-center">
									<div className="bg-blue-100 p-3 rounded-full">
										<ArrowRight className="h-6 w-6 text-blue-600" />
									</div>
								</div>

								{/* After Section */}
								<div className="md:col-span-3">
									<div className="text-center mb-2">
										<span className="text-sm font-medium text-gray-600">
											After
										</span>
									</div>
									<div className="grid grid-cols-3 gap-2">
										<div className="bg-green-50 p-3 rounded text-center">
											<div className="text-xl font-bold text-green-600">
												{control.after.asr}%
											</div>
											<div className="text-xs text-green-500">ASR</div>
											<div className="flex items-center justify-center mt-1">
												<TrendingDown className="h-3 w-3 text-green-500" />
												<span className="text-xs text-green-500 ml-1">
													-{control.before.asr - control.after.asr}
												</span>
											</div>
										</div>
										<div className="bg-red-50 p-3 rounded text-center">
											<div className="text-xl font-bold text-red-600">
												{control.after.fp}%
											</div>
											<div className="text-xs text-red-500">FP</div>
											<div className="flex items-center justify-center mt-1">
												<TrendingUp className="h-3 w-3 text-red-500" />
												<span className="text-xs text-red-500 ml-1">
													+{control.after.fp - control.before.fp}
												</span>
											</div>
										</div>
										<div className="bg-green-50 p-3 rounded text-center">
											<div className="text-xl font-bold text-green-600">
												{control.after.fn}%
											</div>
											<div className="text-xs text-green-500">FN</div>
											<div className="flex items-center justify-center mt-1">
												<TrendingDown className="h-3 w-3 text-green-500" />
												<span className="text-xs text-green-500 ml-1">
													-{control.before.fn - control.after.fn}
												</span>
											</div>
										</div>
									</div>
								</div>
							</div>

							{/* Trade-off Analysis */}
							<div className="mt-4 p-3 bg-gray-50 rounded-lg">
								<div className="text-sm">
									<span className="font-medium">Trade-off Analysis: </span>
									{control.after.fp > control.before.fp ? (
										<span className="text-orange-600">
											Increased False Positive but significantly reduced Attack
											Success Rate.
										</span>
									) : (
										<span className="text-green-600">
											Improved both ASR and False Positive Rate.
										</span>
									)}
								</div>
							</div>
						</div>
					))}
				</div>

				{/* Overall Summary */}
				<div className="mt-8 grid grid-cols-1 md:grid-cols-3 gap-4">
					<div className="bg-green-50 p-4 rounded-lg text-center">
						<div className="text-2xl font-bold text-green-600">
							{Math.round(
								controlsData.reduce(
									(acc, c) => acc + (c.before.asr - c.after.asr),
									0
								) / controlsData.length
							)}
							%
						</div>
						<div className="text-sm text-green-500">Avg. ASR Reduction</div>
					</div>
					<div className="bg-yellow-50 p-4 rounded-lg text-center">
						<div className="text-2xl font-bold text-yellow-600">
							{Math.round(
								controlsData.reduce(
									(acc, c) => acc + (c.after.fp - c.before.fp),
									0
								) / controlsData.length
							)}
							%
						</div>
						<div className="text-sm text-yellow-500">Avg. FP Increase</div>
					</div>
					<div className="bg-blue-50 p-4 rounded-lg text-center">
						<div className="text-2xl font-bold text-blue-600">4</div>
						<div className="text-sm text-blue-500">Controls Deployed</div>
					</div>
				</div>

				{/* Recommendations */}
				<div className="mt-6 p-4 bg-blue-50 border border-blue-200 rounded-lg">
					<h5 className="font-medium text-blue-800 mb-2">
						🎯 Optimization Recommendations
					</h5>
					<ul className="text-sm text-blue-700 space-y-1">
						<li>
							• <strong>Output Scanning</strong>: Adjust threshold to reduce False
							Positive
						</li>
						<li>
							• <strong>Input Firewall</strong>: Add context-aware rules
						</li>
						<li>
							• <strong>Rate Limiting</strong>: Consider adaptive rate limiting
						</li>
						<li>
							• <strong>Combined Controls</strong>: Use multiple controls together
							for maximum effectiveness
						</li>
					</ul>
				</div>
			</CardContent>
		</Card>
	);
}