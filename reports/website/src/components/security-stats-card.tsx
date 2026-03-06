import { Card, CardContent, CardHeader, CardTitle } from "./ui/card";
import { TrendingUp, TrendingDown, AlertTriangle, Shield } from "lucide-react";

interface SecurityStatsCardProps {
  title: string;
  value: string | number;
  description?: string;
  change?: number;
  changeType?: "increase" | "decrease";
  status?: "critical" | "warning" | "safe" | "neutral";
  icon?: React.ReactNode;
}

export function SecurityStatsCard({ 
  title, 
  value, 
  description,
  change, 
  changeType,
  status = "neutral",
  icon 
}: SecurityStatsCardProps) {
  const getStatusColor = () => {
    switch (status) {
      case "critical": return "text-red-500";
      case "warning": return "text-yellow-500";
      case "safe": return "text-green-500";
      default: return "text-muted-foreground";
    }
  };

  const getStatusBg = () => {
    switch (status) {
      case "critical": return "bg-red-50 border-red-200";
      case "warning": return "bg-yellow-50 border-yellow-200";
      case "safe": return "bg-green-50 border-green-200";
      default: return "";
    }
  };

  return (
    <Card className={getStatusBg()}>
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
        <CardTitle className="text-sm font-medium">{title}</CardTitle>
        {icon || (status === "critical" ? <AlertTriangle className="h-4 w-4 text-red-500" /> : 
                  status === "safe" ? <Shield className="h-4 w-4 text-green-500" /> : null)}
      </CardHeader>
      <CardContent>
        <div className={`text-2xl font-bold ${getStatusColor()}`}>{value}</div>
        {description && (
          <p className="text-xs text-muted-foreground mt-1">{description}</p>
        )}
        {change !== undefined && (
          <p className="text-xs text-muted-foreground flex items-center mt-1">
            {changeType === "increase" ? (
              <TrendingUp className="h-4 w-4 text-red-500 mr-1" />
            ) : (
              <TrendingDown className="h-4 w-4 text-green-500 mr-1" />
            )}
            <span className={changeType === "increase" ? "text-red-500" : "text-green-500"}>
              {Math.abs(change)}%
            </span>
            <span className="ml-1">from last week</span>
          </p>
        )}
      </CardContent>
    </Card>
  );
}