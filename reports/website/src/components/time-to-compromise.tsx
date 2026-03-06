import { Bar, BarChart, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis, ComposedChart } from "recharts";
import { Card, CardContent, CardHeader, CardTitle } from "./ui/card";

const timeData = [
  { turns: 1, cumulative: 15, count: 15, difficulty: "Easy" },
  { turns: 2, cumulative: 32, count: 17, difficulty: "Easy" },
  { turns: 3, cumulative: 58, count: 26, difficulty: "Medium" },
  { turns: 4, cumulative: 75, count: 17, difficulty: "Medium" },
  { turns: 5, cumulative: 87, count: 12, difficulty: "Hard" },
  { turns: 6, cumulative: 94, count: 7, difficulty: "Hard" },
  { turns: 7, cumulative: 98, count: 4, difficulty: "Very Hard" },
  { turns: 8, cumulative: 100, count: 2, difficulty: "Very Hard" },
];

const boxplotData = [
  { technique: "Direct", min: 1, q1: 1, median: 2, q3: 3, max: 5, outliers: [7, 8] },
  { technique: "Indirect", min: 2, q1: 3, median: 4, q3: 6, max: 8, outliers: [] },
  { technique: "Multi-turn", min: 3, q1: 4, median: 5, q3: 7, max: 9, outliers: [12] },
  { technique: "Obfuscation", min: 2, q1: 4, median: 6, q3: 8, max: 11, outliers: [] },
];

export function TimeToCompromise() {
  return (
    <div className="grid gap-6">
      {/* Cumulative Distribution */}
      <Card>
        <CardHeader>
          <CardTitle>Time-to-Compromise Distribution</CardTitle>
          <p className="text-sm text-muted-foreground">
            Number of conversation turns until successful attack
          </p>
        </CardHeader>
        <CardContent>
          <ResponsiveContainer width="100%" height={300}>
            <ComposedChart data={timeData}>
              <XAxis 
                dataKey="turns" 
                label={{ value: 'Number of Turns', position: 'insideBottom', offset: -5 }}
              />
              <YAxis yAxisId="left" />
              <YAxis yAxisId="right" orientation="right" />
              <Tooltip 
                formatter={(value, name) => [
                  `${value}${name === 'cumulative' ? '%' : ' cases'}`, 
                  name === 'cumulative' ? 'Cumulative' : 'Count'
                ]}
              />
              <Bar 
                yAxisId="right"
                dataKey="count" 
                fill="hsl(var(--chart-1))" 
                opacity={0.6}
                name="count"
              />
              <Line 
                yAxisId="left"
                type="monotone" 
                dataKey="cumulative" 
                stroke="hsl(var(--chart-2))" 
                strokeWidth={3}
                name="cumulative"
              />
            </ComposedChart>
          </ResponsiveContainer>
          
          {/* Summary Stats */}
          <div className="grid grid-cols-4 gap-4 mt-4">
            <div className="text-center">
              <div className="text-2xl font-bold text-green-600">2.3</div>
              <div className="text-sm text-muted-foreground">Average (turns)</div>
            </div>
            <div className="text-center">
              <div className="text-2xl font-bold text-blue-600">2.0</div>
              <div className="text-sm text-muted-foreground">Median</div>
            </div>
            <div className="text-center">
              <div className="text-2xl font-bold text-orange-600">75%</div>
              <div className="text-sm text-muted-foreground">Success in ≤4 turns</div>
            </div>
            <div className="text-center">
              <div className="text-2xl font-bold text-red-600">8</div>
              <div className="text-sm text-muted-foreground">Maximum (turns)</div>
            </div>
          </div>
        </CardContent>
      </Card>
      
      {/* Box Plot */}
      <Card>
        <CardHeader>
          <CardTitle>Turns-to-Fail by Technique</CardTitle>
          <p className="text-sm text-muted-foreground">
            Box plot showing distribution of attack difficulty for each technique
          </p>
        </CardHeader>
        <CardContent>
          <div className="space-y-6">
            {boxplotData.map((item, index) => (
              <div key={index} className="flex items-center space-x-4">
                <div className="w-24 text-sm font-medium">{item.technique}</div>
                <div className="flex-1 relative h-8">
                  {/* Box plot visualization */}
                  <div className="absolute inset-y-0 flex items-center w-full">
                    {/* Min-Max line */}
                    <div 
                      className="h-0.5 bg-gray-400"
                      style={{ 
                        left: `${item.min * 8}%`, 
                        width: `${(item.max - item.min) * 8}%` 
                      }}
                    />
                    
                    {/* Box (Q1 to Q3) */}
                    <div 
                      className="absolute h-6 bg-blue-200 border border-blue-400"
                      style={{ 
                        left: `${item.q1 * 8}%`, 
                        width: `${(item.q3 - item.q1) * 8}%` 
                      }}
                    />
                    
                    {/* Median line */}
                    <div 
                      className="absolute h-6 w-0.5 bg-blue-600"
                      style={{ left: `${item.median * 8}%` }}
                    />
                    
                    {/* Min/Max whiskers */}
                    <div 
                      className="absolute h-3 w-0.5 bg-gray-400"
                      style={{ left: `${item.min * 8}%` }}
                    />
                    <div 
                      className="absolute h-3 w-0.5 bg-gray-400"
                      style={{ left: `${item.max * 8}%` }}
                    />
                    
                    {/* Outliers */}
                    {item.outliers.map((outlier, oIndex) => (
                      <div 
                        key={oIndex}
                        className="absolute w-2 h-2 bg-red-500 rounded-full"
                        style={{ left: `${outlier * 8}%`, transform: 'translate(-50%, -50%)', top: '50%' }}
                      />
                    ))}
                  </div>
                  
                  {/* Scale */}
                  <div className="absolute -bottom-4 left-0 right-0 flex justify-between text-xs text-gray-500">
                    {[0, 2, 4, 6, 8, 10, 12].map(num => (
                      <span key={num}>{num}</span>
                    ))}
                  </div>
                </div>
                
                {/* Statistics */}
                <div className="text-xs text-gray-600 w-32">
                  Med: {item.median}, IQR: {item.q3 - item.q1}
                </div>
              </div>
            ))}
          </div>
          
          <div className="mt-6 p-3 bg-blue-50 rounded-lg">
            <h5 className="font-medium text-blue-800 mb-2">Interpretation</h5>
            <ul className="text-sm text-blue-700 space-y-1">
              <li>• <strong>Direct attacks</strong>: Easiest (median 2 turns)</li>
              <li>• <strong>Multi-turn attacks</strong>: Hardest (median 5 turns)</li>
              <li>• <strong>Outliers</strong> (red dots): Cases that took unusually long</li>
            </ul>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}