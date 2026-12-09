import { useEffect, useState } from "react";
import { Badge } from "@moonwitness/ui/components/badge";
import { Button } from "@moonwitness/ui/components/button";
import { Card, CardContent, CardHeader, CardTitle } from "@moonwitness/ui/components/card";
import { apiRequest, formatBytes } from "../api";
import type { OpsSummary, SessionAudit } from "../types";

export function OverviewPage({ onError }: { readonly onError: (msg: string) => void }) {
  const [summary, setSummary] = useState<OpsSummary | null>(null);
  const [audit, setAudit] = useState<SessionAudit[]>([]);

  const load = async () => {
    try {
      const [s, a] = await Promise.all([
        apiRequest<OpsSummary>("/api/v1/ops/summary"),
        apiRequest<{ items: SessionAudit[] }>("/api/v1/audit"),
      ]);
      setSummary(s);
      setAudit(a.items);
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to load overview");
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const stats = summary
    ? [
        { label: "Active Sessions", value: String(summary.active_sessions), sub: `${formatBytes(summary.total_octets_in + summary.total_octets_out)} traffic` },
        { label: "Subscribers", value: `${summary.subscriber_active}/${summary.subscriber_total}`, sub: `${summary.profile_total} QoS profiles` },
        { label: "NAS Fleet", value: `${summary.nas_enabled}/${summary.nas_total}`, sub: `${summary.active_outages} active outages` },
        { label: "Vouchers", value: `${summary.vouchers_available}`, sub: `${summary.vouchers_redeemed} redeemed` },
        { label: "FTTx CPEs", value: `${summary.fttx_nodes}`, sub: `${summary.fttx_alarming} optical alarms` },
      ]
    : [];

  return (
    <>
      <div className="noc-row">
        <Button size="sm" variant="outline" onClick={() => void load()}>
          Refresh Telemetry
        </Button>
      </div>
      <div className="noc-grid">
        {stats.map((st) => (
          <Card key={st.label} padding="md">
            <CardHeader>
              <CardTitle>{st.label}</CardTitle>
            </CardHeader>
            <CardContent>
              <div style={{ fontSize: "1.6rem", fontWeight: 700 }}>{st.value}</div>
              <div style={{ fontSize: "0.78rem", opacity: 0.75 }}>{st.sub}</div>
            </CardContent>
          </Card>
        ))}
      </div>
      <Card padding="md">
        <CardHeader>
          <CardTitle>Recent RADIUS & CoA Audit</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="noc-table-wrap">
            <table className="noc-table">
              <thead>
                <tr>
                  <th>Kind</th>
                  <th>User</th>
                  <th>NAS</th>
                  <th>Action</th>
                  <th>Result</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {audit.slice(0, 20).map((row) => (
                  <tr key={row.id}>
                    <td>{row.event_kind}</td>
                    <td>{row.username}</td>
                    <td>{row.nas_ip}</td>
                    <td>{row.action}</td>
                    <td>
                      <Badge variant={row.success ? "success" : "destructive"}>
                        {row.success ? "ok" : "fail"}
                      </Badge>
                    </td>
                    <td>{row.detail ?? "-"}</td>
                  </tr>
                ))}
                {audit.length === 0 && (
                  <tr>
                    <td colSpan={6}>No RADIUS events recorded yet.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>
    </>
  );
}
