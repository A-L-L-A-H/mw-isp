import { useEffect, useState } from "react";
import { Badge } from "@moonwitness/ui/components/badge";
import { Button } from "@moonwitness/ui/components/button";
import { Card, CardContent, CardHeader, CardTitle } from "@moonwitness/ui/components/card";
import { apiRequest, formatBytes } from "../api";
import type { ActiveSession } from "../types";

export function SessionsPage({ onError }: { readonly onError: (msg: string) => void }) {
  const [sessions, setSessions] = useState<ActiveSession[]>([]);

  const load = async () => {
    try {
      const res = await apiRequest<{ items: ActiveSession[] }>("/api/v1/sessions");
      setSessions(res.items);
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to load sessions");
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const kickSession = async (sessionId: string) => {
    try {
      await apiRequest<{ disconnected: boolean }>(`/api/v1/sessions/${encodeURIComponent(sessionId)}/disconnect`, {
        method: "POST",
      });
      await load();
    } catch (err) {
      onError(err instanceof Error ? err.message : "CoA disconnect failed");
    }
  };

  return (
    <Card padding="md">
      <CardHeader>
        <div className="noc-row" style={{ justifyContent: "space-between", width: "100%" }}>
          <CardTitle>RADIUS Sessions & CoA Disconnect</CardTitle>
          <Button size="sm" variant="outline" onClick={() => void load()}>Refresh</Button>
        </div>
      </CardHeader>
      <CardContent>
        <div className="noc-table-wrap">
          <table className="noc-table">
            <thead>
              <tr>
                <th>Session ID</th>
                <th>User</th>
                <th>NAS IP</th>
                <th>Framed IP</th>
                <th>In / Out</th>
                <th>Duration</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((s) => (
                <tr key={s.id}>
                  <td>{s.session_id}</td>
                  <td>{s.username}</td>
                  <td>{s.nas_ip}</td>
                  <td>{s.framed_ip ?? "-"}</td>
                  <td>{formatBytes(s.acct_input_octets)} / {formatBytes(s.acct_output_octets)}</td>
                  <td>{s.acct_session_time}s</td>
                  <td><Badge variant={s.status === "active" ? "success" : "default"}>{s.status}</Badge></td>
                  <td>
                    {s.status === "active" && (
                      <Button size="xs" variant="destructive" onClick={() => void kickSession(s.session_id)}>
                        CoA Kick
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
              {sessions.length === 0 && (
                <tr><td colSpan={8}>No accounting sessions found.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </CardContent>
    </Card>
  );
}
