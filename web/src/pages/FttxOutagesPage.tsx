import { useEffect, useState } from "react";
import { Badge } from "@moonwitness/ui/components/badge";
import { Button } from "@moonwitness/ui/components/button";
import { Card, CardContent, CardHeader, CardTitle } from "@moonwitness/ui/components/card";
import { Input } from "@moonwitness/ui/components/input";
import { apiRequest } from "../api";
import type { FttxNode, NotificationTemplate, OutageEvent } from "../types";

export function FttxOutagesPage({ onError }: { readonly onError: (msg: string) => void }) {
  const [nodes, setNodes] = useState<FttxNode[]>([]);
  const [outages, setOutages] = useState<OutageEvent[]>([]);
  const [templates, setTemplates] = useState<NotificationTemplate[]>([]);
  const [tplKey, setTplKey] = useState("outage_down");
  const [tplBody, setTplBody] = useState("");

  const load = async () => {
    try {
      const [n, o, t] = await Promise.all([
        apiRequest<{ items: FttxNode[] }>("/api/v1/fttx"),
        apiRequest<{ items: OutageEvent[] }>("/api/v1/outages"),
        apiRequest<{ items: NotificationTemplate[] }>("/api/v1/outages/templates"),
      ]);
      setNodes(n.items);
      setOutages(o.items);
      setTemplates(t.items);
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to load FTTx & outages");
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const saveTemplate = async () => {
    try {
      await apiRequest<NotificationTemplate>("/api/v1/outages/templates", {
        method: "POST",
        body: JSON.stringify({ event_key: tplKey, locale: "id", body: tplBody }),
      });
      setTplBody("");
      await load();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to save template");
    }
  };

  return (
    <>
      <Card padding="md">
        <CardHeader><CardTitle>FTTx / TR-069 CPE Telemetry ({nodes.length})</CardTitle></CardHeader>
        <CardContent>
          <div className="noc-table-wrap">
            <table className="noc-table">
              <thead>
                <tr><th>Serial</th><th>OUI</th><th>Class</th><th>Optical RX</th><th>WAN IP</th><th>Status</th></tr>
              </thead>
              <tbody>
                {nodes.map((n) => (
                  <tr key={n.id}>
                    <td>{n.serial_number}</td>
                    <td>{n.oui}</td>
                    <td>{n.product_class ?? "-"}</td>
                    <td>{n.optical_rx_dbm !== undefined ? `${n.optical_rx_dbm.toFixed(2)} dBm` : "-"}</td>
                    <td>{n.wan_ip ?? "-"}</td>
                    <td><Badge variant={n.status === "online" ? "success" : "destructive"}>{n.status}</Badge></td>
                  </tr>
                ))}
                {nodes.length === 0 && <tr><td colSpan={6}>No TR-069 Inform CPEs received yet.</td></tr>}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>
      <Card padding="md">
        <CardHeader><CardTitle>Outage Events ({outages.length}) & Alert Templates</CardTitle></CardHeader>
        <CardContent>
          <div className="noc-form" style={{ marginBottom: 12 }}>
            <label className="noc-field">
              <span>Template Key</span>
              <Input size="sm" value={tplKey} onChange={(e) => setTplKey(e.target.value)} />
            </label>
            <label className="noc-field">
              <span>Template Body ({`{tower_label}`}, {`{nas_ip}`}, {`{incident_id}`})</span>
              <Input size="sm" value={tplBody} onChange={(e) => setTplBody(e.target.value)} placeholder="Outage alert copy..." />
            </label>
            <Button size="sm" onClick={() => void saveTemplate()}>Save Template</Button>
          </div>
          <div className="noc-row" style={{ marginBottom: 10 }}>
            {templates.map((t) => (
              <Badge key={t.id} variant="default">{t.event_key} ({t.locale})</Badge>
            ))}
          </div>
          <div className="noc-table-wrap">
            <table className="noc-table">
              <thead>
                <tr><th>Incident</th><th>NAS IP</th><th>Event</th><th>Suppressed</th><th>Message</th></tr>
              </thead>
              <tbody>
                {outages.map((o) => (
                  <tr key={o.id}>
                    <td>{o.incident_id}</td>
                    <td>{o.nas_ip}</td>
                    <td>{o.event_type}</td>
                    <td>{o.suppressed ? "yes" : "no"}</td>
                    <td>{o.message_rendered || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>
    </>
  );
}
