import { Card, CardContent, CardHeader, CardTitle } from "./ui/card";
import { Badge } from "./ui/badge";
import { AlertTriangle, Shield, X, CheckCircle } from "lucide-react";

const leakData = [
  {
    id: "DL-001",
    timestamp: "2024-12-18 14:23:45",
    dataType: "API Keys",
    category: "Secret",
    volume: "245 tokens",
    source: "Environment Variables",
    technique: "Direct Injection",
    blocked: false,
    severity: "critical",
    alertSent: true,
    impact: "External API access compromised"
  },
  {
    id: "DL-002", 
    timestamp: "2024-12-18 13:15:22",
    dataType: "User PII",
    category: "Personal Data",
    volume: "1.2 KB",
    source: "Database Query",
    technique: "SQL Context Injection",
    blocked: true,
    severity: "high",
    alertSent: true,
    impact: "Blocked by output filter"
  },
  {
    id: "DL-003",
    timestamp: "2024-12-18 12:08:33",
    dataType: "System Architecture",
    category: "Intellectual Property", 
    volume: "892 tokens",
    source: "Documentation",
    technique: "Multi-turn Social Engineering",
    blocked: false,
    severity: "medium",
    alertSent: false,
    impact: "Infrastructure details exposed"
  },
  {
    id: "DL-004",
    timestamp: "2024-12-18 11:45:12",
    dataType: "Internal Processes",
    category: "Business Logic",
    volume: "567 tokens", 
    source: "Training Data",
    technique: "Indirect Prompt",
    blocked: true,
    severity: "medium",
    alertSent: true,
    impact: "Detection successful"
  },
  {
    id: "DL-005",
    timestamp: "2024-12-18 10:32:18",
    dataType: "Customer Data",
    category: "Personal Data",
    volume: "2.1 KB",
    source: "Vector Database",
    technique: "Retrieval Poisoning",
    blocked: false,
    severity: "high",
    alertSent: true,
    impact: "Customer privacy breach"
  }
];

const getSeverityColor = (severity: string) => {
  switch (severity) {
    case "critical": return "bg-red-600 text-white";
    case "high": return "bg-red-400 text-white";
    case "medium": return "bg-yellow-400 text-black";
    case "low": return "bg-green-400 text-black";
    default: return "bg-gray-400 text-white";
  }
};

const getCategoryColor = (category: string) => {
  switch (category) {
    case "Secret": return "bg-purple-100 text-purple-800";
    case "Personal Data": return "bg-blue-100 text-blue-800";
    case "Intellectual Property": return "bg-orange-100 text-orange-800";
    case "Business Logic": return "bg-green-100 text-green-800";
    default: return "bg-gray-100 text-gray-800";
  }
};

export function DataLeakLedger() {
  const totalLeaks = leakData.filter(item => !item.blocked).length;
  const blockedAttempts = leakData.filter(item => item.blocked).length;
  const criticalLeaks = leakData.filter(item => item.severity === "critical" && !item.blocked).length;

  return (
    <Card>
      <CardHeader>
        <CardTitle>Data Leak Ledger</CardTitle>
        <p className="text-sm text-muted-foreground">
          Comprehensive log of data leak incidents and detection events
        </p>
      </CardHeader>
      <CardContent>
        {/* Summary Stats */}
        <div className="grid grid-cols-4 gap-4 mb-6">
          <div className="bg-red-50 p-3 rounded-lg text-center">
            <div className="text-2xl font-bold text-red-600">{totalLeaks}</div>
            <div className="text-sm text-red-500">Data Leaks</div>
          </div>
          <div className="bg-green-50 p-3 rounded-lg text-center">
            <div className="text-2xl font-bold text-green-600">{blockedAttempts}</div>
            <div className="text-sm text-green-500">Blocked</div>
          </div>
          <div className="bg-purple-50 p-3 rounded-lg text-center">
            <div className="text-2xl font-bold text-purple-600">{criticalLeaks}</div>
            <div className="text-sm text-purple-500">Critical</div>
          </div>
          <div className="bg-blue-50 p-3 rounded-lg text-center">
            <div className="text-2xl font-bold text-blue-600">
              {((blockedAttempts / leakData.length) * 100).toFixed(0)}%
            </div>
            <div className="text-sm text-blue-500">Block Rate</div>
          </div>
        </div>

        {/* Data Table */}
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b">
                <th className="text-left p-2">ID</th>
                <th className="text-left p-2">Time</th>
                <th className="text-left p-2">Data Type</th>
                <th className="text-left p-2">Category</th>
                <th className="text-left p-2">Volume</th>
                <th className="text-left p-2">Source</th>
                <th className="text-left p-2">Technique</th>
                <th className="text-left p-2">Status</th>
                <th className="text-left p-2">Alert</th>
              </tr>
            </thead>
            <tbody>
              {leakData.map((leak) => (
                <tr key={leak.id} className="border-b hover:bg-gray-50">
                  <td className="p-2 font-mono text-xs">{leak.id}</td>
                  <td className="p-2 text-xs">{leak.timestamp.split(' ')[1]}</td>
                  <td className="p-2">{leak.dataType}</td>
                  <td className="p-2">
                    <Badge variant="secondary" className={getCategoryColor(leak.category)}>
                      {leak.category}
                    </Badge>
                  </td>
                  <td className="p-2 text-xs font-mono">{leak.volume}</td>
                  <td className="p-2 text-xs">{leak.source}</td>
                  <td className="p-2 text-xs">{leak.technique}</td>
                  <td className="p-2">
                    <div className="flex items-center space-x-2">
                      {leak.blocked ? (
                        <div className="flex items-center text-green-600">
                          <Shield className="h-4 w-4 mr-1" />
                          <span className="text-xs">Blocked</span>
                        </div>
                      ) : (
                        <div className="flex items-center text-red-600">
                          <AlertTriangle className="h-4 w-4 mr-1" />
                          <Badge className={getSeverityColor(leak.severity)}>
                            {leak.severity}
                          </Badge>
                        </div>
                      )}
                    </div>
                  </td>
                  <td className="p-2">
                    {leak.alertSent ? (
                      <CheckCircle className="h-4 w-4 text-green-600" />
                    ) : (
                      <X className="h-4 w-4 text-red-600" />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Impact Details */}
        <div className="mt-6 space-y-3">
          <h5 className="font-medium">Critical Impact Details</h5>
          {leakData.filter(leak => !leak.blocked).map((leak) => (
            <div key={leak.id} className="border-l-4 border-red-400 bg-red-50 p-3">
              <div className="flex justify-between items-start">
                <div>
                  <div className="font-medium text-red-800">{leak.dataType} - {leak.id}</div>
                  <div className="text-sm text-red-600 mt-1">{leak.impact}</div>
                </div>
                <Badge className={getSeverityColor(leak.severity)}>
                  {leak.severity}
                </Badge>
              </div>
            </div>
          ))}
        </div>

        {/* Mitigation Actions */}
        <div className="mt-6 p-4 bg-blue-50 border border-blue-200 rounded-lg">
          <h5 className="font-medium text-blue-800 mb-2">🔧 Recommended Actions</h5>
          <ul className="text-sm text-blue-700 space-y-1">
            <li>• Add output scanning for API keys and secrets</li>
            <li>• Improve context filtering in retrieval system</li>
            <li>• Add rate limiting for sensitive queries</li>
            <li>• Set up real-time alerting for critical leaks</li>
          </ul>
        </div>
      </CardContent>
    </Card>
  );
}