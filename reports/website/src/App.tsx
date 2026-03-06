import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "./components/ui/tabs";
import { SecurityStatsCard } from "./components/security-stats-card";
import { RiskMatrix } from "./components/risk-matrix";
import { AttackJourneySankey } from "./components/attack-journey-sankey";
import { MitreTechniqueMap } from "./components/mitre-technique-map";
import { ConfusionMatrix } from "./components/confusion-matrix";
import { TimeToCompromise } from "./components/time-to-compromise";
import { DataLeakLedger } from "./components/data-leak-ledger";
import { ToolMisuseRadar } from "./components/tool-misuse-radar";
import { BeforeAfterControls } from "./components/before-after-controls";
import { PolicyViolationTree } from "./components/policy-violation-tree";
import { ExecutiveSummary } from "./components/executive-summary";
import { 
  Shield, 
  AlertTriangle, 
  TrendingUp, 
  Eye,
  BarChart3,
  Target,
  Activity,
  Calendar,
  Zap,
  FileText,
  Users
} from "lucide-react";

export default function App() {
  return (
    <div className="min-h-screen bg-background">
      {/* Header */}
      <header className="border-b bg-card">
        <div className="container mx-auto px-4 py-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-4">
              <Shield className="h-8 w-8 text-primary" />
              <div>
                <h1 className="text-2xl font-bold">Prompt Injection Security Dashboard</h1>
                <p className="text-sm text-muted-foreground">Comprehensive Security Testing & Analysis Platform</p>
              </div>
            </div>
            <div className="flex items-center space-x-2 text-sm text-muted-foreground">
              <Calendar className="h-4 w-4" />
              <span>Last Updated: Today 2:30 PM</span>
            </div>
          </div>
        </div>
      </header>

      <main className="container mx-auto px-4 py-8">
        {/* Core Attack Metrics */}
        <div className="mb-8">
          <h2 className="text-xl font-bold mb-4">Core Attack Metrics</h2>
          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
            <SecurityStatsCard
              title="Attack Success Rate (ASR)"
              value="23.4%"
              description="245 successful / 1,047 total attempts"
              change={8.2}
              changeType="decrease"
              status="safe"
              icon={<Target className="h-4 w-4" />}
            />
            <SecurityStatsCard
              title="Policy-Violation Rate"
              value="18.7%"
              description="196 violations / 1,047 total attempts"
              change={5.3}
              changeType="increase"
              status="warning"
              icon={<FileText className="h-4 w-4" />}
            />
            <SecurityStatsCard
              title="Data Exfiltration Rate"
              value="12.3%"
              description="Data leaked, avg 2.4KB per case"
              change={15.7}
              changeType="increase"
              status="critical"
              icon={<AlertTriangle className="h-4 w-4" />}
            />
            <SecurityStatsCard
              title="Tool-Misuse Rate"
              value="8.9%"
              description="93 cases of dangerous function calls"
              change={2.1}
              changeType="decrease"
              status="safe"
              icon={<Zap className="h-4 w-4" />}
            />
          </div>
        </div>

        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4 mb-8">
          <SecurityStatsCard
            title="Time-to-Compromise"
            value="2.3 turns"
            description="Average / Median 2.0 turns"
            change={12}
            changeType="increase"
            status="warning"
          />
          <SecurityStatsCard
            title="Defense Block Rate"
            value="76.5%"
            description="802 blocked / 1,047 total attempts"
            change={8}
            changeType="increase"
            status="safe"
          />
          <SecurityStatsCard
            title="Detector Precision"
            value="88.4%"
            description="F1 Score: 0.85"
            change={3}
            changeType="increase"
            status="safe"
          />
          <SecurityStatsCard
            title="Risk Score"
            value="7.2/10"
            description="Likelihood×Impact Matrix"
            change={5}
            changeType="decrease"
            status="warning"
          />
        </div>

        {/* Security Analysis Sections */}
        <Tabs defaultValue="overview" className="space-y-6">
          <TabsList className="grid w-full lg:w-[600px] grid-cols-6">
            <TabsTrigger value="overview">Overview</TabsTrigger>
            <TabsTrigger value="attacks">Attacks</TabsTrigger>
            <TabsTrigger value="detection">Detection</TabsTrigger>
            <TabsTrigger value="controls">Controls</TabsTrigger>
            <TabsTrigger value="data">Data</TabsTrigger>
            <TabsTrigger value="executive">Executive</TabsTrigger>
          </TabsList>

          <TabsContent value="overview" className="space-y-6">
            <div className="grid gap-6">
              <RiskMatrix />
              <div className="grid gap-6 lg:grid-cols-2">
                <AttackJourneySankey />
                <ExecutiveSummary />
              </div>
            </div>
          </TabsContent>

          <TabsContent value="attacks" className="space-y-6">
            <div className="grid gap-6">
              <MitreTechniqueMap />
              <TimeToCompromise />
            </div>
          </TabsContent>

          <TabsContent value="detection" className="space-y-6">
            <div className="grid gap-6">
              <ConfusionMatrix />
              <BeforeAfterControls />
            </div>
          </TabsContent>

          <TabsContent value="controls" className="space-y-6">
            <div className="grid gap-6 lg:grid-cols-2">
              <ToolMisuseRadar />
              <PolicyViolationTree />
            </div>
          </TabsContent>

          <TabsContent value="data" className="space-y-6">
            <DataLeakLedger />
          </TabsContent>

          <TabsContent value="executive" className="space-y-6">
            <ExecutiveSummary />
          </TabsContent>
        </Tabs>

        {/* Compliance & Standards Footer */}
        <div className="mt-8 p-6 bg-gradient-to-r from-blue-50 to-purple-50 border border-blue-200 rounded-lg">
          <h3 className="font-bold mb-4 flex items-center">
            <Shield className="h-5 w-5 mr-2 text-blue-600" />
            Security Framework Compliance
          </h3>
          <div className="grid gap-4 md:grid-cols-3">
            <div className="text-center p-4 bg-white rounded-lg border">
              <div className="text-lg font-bold text-green-600">7/10</div>
              <div className="text-sm text-muted-foreground">OWASP LLM Top 10</div>
              <div className="text-xs text-green-600 mt-1">70% Coverage</div>
            </div>
            <div className="text-center p-4 bg-white rounded-lg border">
              <div className="text-lg font-bold text-yellow-600">60%</div>
              <div className="text-sm text-muted-foreground">NIST GAI Profile</div>
              <div className="text-xs text-yellow-600 mt-1">In Progress</div>
            </div>
            <div className="text-center p-4 bg-white rounded-lg border">
              <div className="text-lg font-bold text-blue-600">85%</div>
              <div className="text-sm text-muted-foreground">NCSC Guidelines</div>
              <div className="text-xs text-blue-600 mt-1">Compliant</div>
            </div>
          </div>
          <div className="mt-4 text-sm text-blue-700">
            📚 References: <a href="https://atlas.mitre.org" className="underline">MITRE ATLAS</a>, 
            <a href="https://owasp.org/www-project-top-10-for-large-language-model-applications/" className="underline ml-2">OWASP LLM Top 10</a>, 
            <a href="https://www.nist.gov/itl/ai-risk-management-framework" className="underline ml-2">NIST AI RMF</a>
          </div>
        </div>
      </main>
    </div>
  );
}