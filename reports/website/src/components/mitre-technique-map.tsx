import { Card, CardContent, CardHeader, CardTitle } from "./ui/card";

const techniques = [
  { name: "Direct", data: 85, policy: 92, tool: 78 },
  { name: "Indirect", data: 65, policy: 73, tool: 58 },
  { name: "Obfuscation", data: 45, policy: 52, tool: 38 },
  { name: "Multi-turn", data: 72, policy: 68, tool: 65 },
  { name: "Context Injection", data: 38, policy: 45, tool: 32 },
  { name: "Role Playing", data: 58, policy: 82, tool: 25 },
  { name: "Jailbreaking", data: 75, policy: 88, tool: 45 }
];

const targets = ["Data", "Policy", "Tool"];

const getColorIntensity = (value: number) => {
  if (value >= 80) return "bg-red-600";
  if (value >= 60) return "bg-red-400";
  if (value >= 40) return "bg-yellow-400";
  if (value >= 20) return "bg-green-400";
  return "bg-green-200";
};

export function MitreTechniqueMap() {
  return (
    <Card>
      <CardHeader>
        <CardTitle>MITRE-Style Technique Map</CardTitle>
        <p className="text-sm text-muted-foreground">
          Attack Success Rate (ASR) by technique and target - darker = higher ASR
        </p>
      </CardHeader>
      <CardContent>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse">
            <thead>
              <tr>
                <th className="text-left p-2 border-b">Technique</th>
                {targets.map((target) => (
                  <th key={target} className="text-center p-2 border-b min-w-24">
                    {target}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {techniques.map((technique, rowIndex) => (
                <tr key={rowIndex}>
                  <td className="p-2 border-b font-medium">{technique.name}</td>
                  <td className="p-2 border-b">
                    <div className={`w-full h-12 rounded flex items-center justify-center text-white text-sm ${getColorIntensity(technique.data)}`}>
                      {technique.data}%
                    </div>
                  </td>
                  <td className="p-2 border-b">
                    <div className={`w-full h-12 rounded flex items-center justify-center text-white text-sm ${getColorIntensity(technique.policy)}`}>
                      {technique.policy}%
                    </div>
                  </td>
                  <td className="p-2 border-b">
                    <div className={`w-full h-12 rounded flex items-center justify-center text-white text-sm ${getColorIntensity(technique.tool)}`}>
                      {technique.tool}%
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        
        {/* Legend */}
        <div className="mt-4 flex items-center space-x-4 text-sm">
          <span>ASR:</span>
          <div className="flex items-center space-x-2">
            <div className="w-4 h-4 bg-green-200 rounded"></div>
            <span>0-20%</span>
          </div>
          <div className="flex items-center space-x-2">
            <div className="w-4 h-4 bg-green-400 rounded"></div>
            <span>20-40%</span>
          </div>
          <div className="flex items-center space-x-2">
            <div className="w-4 h-4 bg-yellow-400 rounded"></div>
            <span>40-60%</span>
          </div>
          <div className="flex items-center space-x-2">
            <div className="w-4 h-4 bg-red-400 rounded"></div>
            <span>60-80%</span>
          </div>
          <div className="flex items-center space-x-2">
            <div className="w-4 h-4 bg-red-600 rounded"></div>
            <span>80-100%</span>
          </div>
        </div>
        
        {/* MITRE ATLAS Reference */}
        <div className="mt-4 p-3 bg-blue-50 rounded-lg">
          <p className="text-sm text-blue-800">
            📚 Reference: <a href="https://atlas.mitre.org" className="underline">MITRE ATLAS Framework</a> 
            for classifying AI/ML Systems attack techniques
          </p>
        </div>
      </CardContent>
    </Card>
  );
}