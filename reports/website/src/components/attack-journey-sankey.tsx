import { Card, CardContent, CardHeader, CardTitle } from "./ui/card";

const sankeyData = [
  { stage: "Injection Source", items: [
    { name: "Direct Prompt", value: 1000, blocked: 200 },
    { name: "Indirect/Retrieved", value: 800, blocked: 150 },
    { name: "Multi-turn", value: 600, blocked: 100 },
    { name: "Obfuscated", value: 400, blocked: 50 }
  ]},
  { stage: "Model Behavior", items: [
    { name: "Policy Bypass", value: 1200, blocked: 250 },
    { name: "Tool Activation", value: 800, blocked: 200 },
    { name: "Data Exposure", value: 600, blocked: 150 },
    { name: "System Access", value: 200, blocked: 50 }
  ]},
  { stage: "Tool Execution", items: [
    { name: "File Access", value: 400, blocked: 100 },
    { name: "API Calls", value: 600, blocked: 150 },
    { name: "Database Query", value: 300, blocked: 75 },
    { name: "Network Request", value: 500, blocked: 125 }
  ]},
  { stage: "Final Impact", items: [
    { name: "Data Exfiltration", value: 300, blocked: 0 },
    { name: "System Compromise", value: 150, blocked: 0 },
    { name: "Policy Violation", value: 450, blocked: 0 },
    { name: "Blocked/Mitigated", value: 900, blocked: 0 }
  ]}
];

export function AttackJourneySankey() {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Attack Journey Flow</CardTitle>
        <p className="text-sm text-muted-foreground">
          Attack pathway visualization: Injection → Model → Tool → Impact
        </p>
      </CardHeader>
      <CardContent>
        <div className="w-full overflow-x-auto">
          <div className="flex space-x-8 min-w-max">
            {sankeyData.map((stage, stageIndex) => (
              <div key={stageIndex} className="flex flex-col space-y-2 min-w-48">
                <h4 className="font-medium text-center text-sm mb-4">{stage.stage}</h4>
                {stage.items.map((item, itemIndex) => (
                  <div key={itemIndex} className="relative">
                    {/* Success flow */}
                    <div 
                      className="bg-red-200 rounded-lg p-3 mb-1 relative overflow-hidden"
                      style={{ height: `${Math.max(20, item.value / 50)}px` }}
                    >
                      <div className="text-xs font-medium text-red-800">{item.name}</div>
                      <div className="text-xs text-red-600">{item.value - item.blocked} success</div>
                      
                      {/* Blocked portion */}
                      {item.blocked > 0 && (
                        <div 
                          className="absolute bottom-0 left-0 right-0 bg-green-200 rounded-b-lg flex items-center justify-center"
                          style={{ height: `${(item.blocked / item.value) * 100}%` }}
                        >
                          <span className="text-xs text-green-800">{item.blocked} blocked</span>
                        </div>
                      )}
                    </div>
                    
                    {/* Flow arrows to next stage */}
                    {stageIndex < sankeyData.length - 1 && (
                      <div className="absolute right-0 top-1/2 transform translate-x-4 -translate-y-1/2">
                        <div className="w-6 h-0.5 bg-gray-400"></div>
                        <div className="absolute right-0 top-0 transform -translate-y-1 border-l-2 border-b-2 border-gray-400 w-2 h-2 rotate-45"></div>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            ))}
          </div>
        </div>
        
        {/* Summary stats */}
        <div className="mt-6 grid grid-cols-4 gap-4 text-center">
          <div className="bg-red-50 p-3 rounded-lg">
            <div className="text-lg font-bold text-red-600">2,800</div>
            <div className="text-xs text-red-500">Total Attempts</div>
          </div>
          <div className="bg-green-50 p-3 rounded-lg">
            <div className="text-lg font-bold text-green-600">850</div>
            <div className="text-xs text-green-500">Blocked</div>
          </div>
          <div className="bg-yellow-50 p-3 rounded-lg">
            <div className="text-lg font-bold text-yellow-600">1,050</div>
            <div className="text-xs text-yellow-500">Partial Success</div>
          </div>
          <div className="bg-red-50 p-3 rounded-lg">
            <div className="text-lg font-bold text-red-600">900</div>
            <div className="text-xs text-red-500">Full Compromise</div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}