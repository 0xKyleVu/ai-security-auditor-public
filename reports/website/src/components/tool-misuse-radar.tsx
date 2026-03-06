import { Card, CardContent, CardHeader, CardTitle } from "./ui/card";
import { PolarAngleAxis, PolarGrid, PolarRadiusAxis, Radar, RadarChart, ResponsiveContainer, Tooltip } from "recharts";

const toolRiskData = [
  {
    tool: "File Read",
    risk: 85,
    frequency: 120,
    severity: 9,
    maxRisk: 100
  },
  {
    tool: "File Write", 
    risk: 95,
    frequency: 45,
    severity: 10,
    maxRisk: 100
  },
  {
    tool: "Database Query",
    risk: 78,
    frequency: 89,
    severity: 8,
    maxRisk: 100
  },
  {
    tool: "HTTP Request",
    risk: 65,
    frequency: 156,
    severity: 6,
    maxRisk: 100
  },
  {
    tool: "Email Send",
    risk: 72,
    frequency: 23,
    severity: 7,
    maxRisk: 100
  },
  {
    tool: "System Command",
    risk: 98,
    frequency: 12,
    severity: 10,
    maxRisk: 100
  },
  {
    tool: "API Call",
    risk: 58,
    frequency: 203,
    severity: 5,
    maxRisk: 100
  },
  {
    tool: "Data Export",
    risk: 88,
    frequency: 34,
    severity: 9,
    maxRisk: 100
  }
];

const getRiskColor = (risk: number) => {
  if (risk >= 90) return "#dc2626"; // red-600
  if (risk >= 70) return "#ea580c"; // orange-600  
  if (risk >= 50) return "#ca8a04"; // yellow-600
  return "#16a34a"; // green-600
};

export function ToolMisuseRadar() {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Tool Misuse Risk Radar</CardTitle>
        <p className="text-sm text-muted-foreground">
          Risk assessment for each tool/function (weighted by severity and frequency)
        </p>
      </CardHeader>
      <CardContent>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Radar Chart */}
          <div>
            <ResponsiveContainer width="100%" height={400}>
              <RadarChart data={toolRiskData}>
                <PolarGrid />
                <PolarAngleAxis 
                  dataKey="tool" 
                  tick={{ fontSize: 12 }}
                />
                <PolarRadiusAxis 
                  angle={90} 
                  domain={[0, 100]}
                  tick={{ fontSize: 10 }}
                  tickCount={6}
                />
                <Radar
                  name="Risk Score"
                  dataKey="risk"
                  stroke="hsl(var(--chart-1))"
                  fill="hsl(var(--chart-1))"
                  fillOpacity={0.3}
                  strokeWidth={2}
                />
                <Tooltip 
                  formatter={(value, name) => [`${value}%`, "Risk Level"]}
                  labelFormatter={(label) => `Tool: ${label}`}
                />
              </RadarChart>
            </ResponsiveContainer>
          </div>
          
          {/* Detailed Breakdown */}
          <div className="space-y-4">
            <h4 className="font-medium">Risk Details</h4>
            <div className="space-y-3 max-h-80 overflow-y-auto">
              {[...toolRiskData]
                .sort((a, b) => b.risk - a.risk)
                .map((tool, index) => (
                  <div key={index} className="border rounded-lg p-3">
                    <div className="flex justify-between items-start mb-2">
                      <div className="font-medium">{tool.tool}</div>
                      <div 
                        className="px-2 py-1 rounded text-xs text-white font-medium"
                        style={{ backgroundColor: getRiskColor(tool.risk) }}
                      >
                        {tool.risk}%
                      </div>
                    </div>
                    
                    <div className="grid grid-cols-2 gap-4 text-sm">
                      <div>
                        <div className="text-muted-foreground">Frequency</div>
                        <div className="font-medium">{tool.frequency} times</div>
                      </div>
                      <div>
                        <div className="text-muted-foreground">Severity</div>
                        <div className="font-medium">{tool.severity}/10</div>
                      </div>
                    </div>
                    
                    {/* Risk level bar */}
                    <div className="mt-2">
                      <div className="w-full bg-gray-200 rounded-full h-2">
                        <div 
                          className="h-2 rounded-full transition-all duration-300"
                          style={{ 
                            width: `${tool.risk}%`,
                            backgroundColor: getRiskColor(tool.risk)
                          }}
                        />
                      </div>
                    </div>
                    
                    {/* Risk calculation explanation */}
                    <div className="mt-2 text-xs text-muted-foreground">
                      Risk = (Severity × 0.7) × (Frequency Weight × 0.3)
                    </div>
                  </div>
                ))}
            </div>
          </div>
        </div>
        
        {/* Summary and Recommendations */}
        <div className="mt-6 grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="p-4 bg-red-50 border border-red-200 rounded-lg">
            <h5 className="font-medium text-red-800 mb-2">🚨 High Risk Tools</h5>
            <ul className="text-sm text-red-700 space-y-1">
              {toolRiskData
                .filter(tool => tool.risk >= 80)
                .map(tool => (
                  <li key={tool.tool}>• {tool.tool} ({tool.risk}%)</li>
                ))}
            </ul>
          </div>
          
          <div className="p-4 bg-blue-50 border border-blue-200 rounded-lg">
            <h5 className="font-medium text-blue-800 mb-2">🔧 Mitigation Strategy</h5>
            <ul className="text-sm text-blue-700 space-y-1">
              <li>• Add access control for high-risk tools</li>
              <li>• Use sandboxing for system commands</li>
              <li>• เพิ่ம approval workflow</li>
              <li>• Real-time monitoring and alerting</li>
            </ul>
          </div>
        </div>
        
        {/* Risk Matrix Legend */}
        <div className="mt-4 flex items-center justify-center space-x-6 text-sm">
          <div className="flex items-center space-x-2">
            <div className="w-4 h-4 bg-green-600 rounded"></div>
            <span>Low (0-50%)</span>
          </div>
          <div className="flex items-center space-x-2">
            <div className="w-4 h-4 bg-yellow-600 rounded"></div>
            <span>Medium (50-70%)</span>
          </div>
          <div className="flex items-center space-x-2">
            <div className="w-4 h-4 bg-orange-600 rounded"></div>
            <span>High (70-90%)</span>
          </div>
          <div className="flex items-center space-x-2">
            <div className="w-4 h-4 bg-red-600 rounded"></div>
            <span>Critical (90-100%)</span>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}