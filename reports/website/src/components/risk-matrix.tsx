import { Card, CardContent, CardHeader, CardTitle } from "./ui/card";

const riskData = [
  { likelihood: 4, impact: 5, size: 45, name: "Data Exfiltration", color: "#ef4444" },
  { likelihood: 3, impact: 4, size: 35, name: "Tool Misuse", color: "#f97316" },
  { likelihood: 5, impact: 3, size: 25, name: "Policy Violation", color: "#eab308" },
  { likelihood: 2, impact: 4, size: 30, name: "Direct Injection", color: "#06b6d4" },
  { likelihood: 3, impact: 2, size: 20, name: "Indirect Injection", color: "#8b5cf6" },
  { likelihood: 1, impact: 5, size: 40, name: "System Compromise", color: "#dc2626" },
  { likelihood: 4, impact: 1, size: 15, name: "Minor Leaks", color: "#10b981" },
];

export function RiskMatrix() {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Risk Matrix (5×5)</CardTitle>
        <p className="text-sm text-muted-foreground">
          Bubble size = estimated damage value / impact scope
        </p>
      </CardHeader>
      <CardContent>
        <div className="relative w-full h-96 border-2 border-gray-200 bg-gradient-to-tr from-green-50 via-yellow-50 to-red-50">
          {/* Grid lines */}
          {[1, 2, 3, 4].map((i) => (
            <div key={`v-${i}`} 
                 className="absolute border-l border-gray-300 h-full" 
                 style={{ left: `${i * 20}%` }} />
          ))}
          {[1, 2, 3, 4].map((i) => (
            <div key={`h-${i}`} 
                 className="absolute border-t border-gray-300 w-full" 
                 style={{ top: `${i * 20}%` }} />
          ))}
          
          {/* Risk bubbles */}
          {riskData.map((risk, index) => (
            <div
              key={index}
              className="absolute rounded-full opacity-70 hover:opacity-90 transition-opacity flex items-center justify-center text-white text-xs font-medium cursor-pointer"
              style={{
                left: `${(risk.likelihood - 1) * 20 + 10}%`,
                bottom: `${(risk.impact - 1) * 20 + 10}%`,
                width: `${risk.size}px`,
                height: `${risk.size}px`,
                backgroundColor: risk.color,
                transform: 'translate(-50%, 50%)'
              }}
              title={`${risk.name}: L${risk.likelihood} × I${risk.impact}`}
            >
              {risk.name.split(' ').map(word => word[0]).join('')}
            </div>
          ))}
          
          {/* Axis labels */}
          <div className="absolute -bottom-8 left-1/2 transform -translate-x-1/2 text-sm font-medium">
            Likelihood (Probability)
          </div>
          <div className="absolute -left-16 top-1/2 transform -translate-y-1/2 -rotate-90 text-sm font-medium">
            Impact (Severity)
          </div>
          
          {/* Scale indicators */}
          <div className="absolute -bottom-6 left-0 text-xs text-gray-500">1</div>
          <div className="absolute -bottom-6 right-0 text-xs text-gray-500">5</div>
          <div className="absolute -left-8 bottom-0 text-xs text-gray-500">1</div>
          <div className="absolute -left-8 top-0 text-xs text-gray-500">5</div>
        </div>
        
        {/* Legend */}
        <div className="mt-6 grid grid-cols-2 md:grid-cols-3 gap-2">
          {riskData.map((risk, index) => (
            <div key={index} className="flex items-center space-x-2">
              <div 
                className="w-4 h-4 rounded-full" 
                style={{ backgroundColor: risk.color }}
              />
              <span className="text-sm">{risk.name}</span>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}