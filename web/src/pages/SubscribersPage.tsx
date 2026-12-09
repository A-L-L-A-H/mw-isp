import { useEffect, useState } from "react";
import { Badge } from "@moonwitness/ui/components/badge";
import { Button } from "@moonwitness/ui/components/button";
import { Card, CardContent, CardHeader, CardTitle } from "@moonwitness/ui/components/card";
import { Input } from "@moonwitness/ui/components/input";
import { apiRequest, formatBytes } from "../api";
import type { BandwidthProfile, Subscriber } from "../types";

export function SubscribersPage({ onError }: { readonly onError: (msg: string) => void }) {
  const [subs, setSubs] = useState<Subscriber[]>([]);
  const [profiles, setProfiles] = useState<BandwidthProfile[]>([]);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [dlKbps, setDlKbps] = useState("20480");
  const [ulKbps, setUlKbps] = useState("10240");
  const [profName, setProfName] = useState("");

  const load = async () => {
    try {
      const [s, p] = await Promise.all([
        apiRequest<{ items: Subscriber[] }>("/api/v1/subscribers"),
        apiRequest<{ items: BandwidthProfile[] }>("/api/v1/profiles"),
      ]);
      setSubs(s.items);
      setProfiles(p.items);
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to load subscribers");
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const saveSubscriber = async () => {
    try {
      await apiRequest<Subscriber>("/api/v1/subscribers", {
        method: "POST",
        body: JSON.stringify({
          username,
          password,
          download_kbps: Number(dlKbps) || 20480,
          upload_kbps: Number(ulKbps) || 10240,
          max_concurrency: 1,
          status: "active",
          billing_state: "active",
        }),
      });
      setUsername("");
      setPassword("");
      await load();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to save subscriber");
    }
  };

  const saveProfile = async () => {
    try {
      await apiRequest<BandwidthProfile>("/api/v1/profiles", {
        method: "POST",
        body: JSON.stringify({
          name: profName,
          download_kbps: Number(dlKbps) || 20480,
          upload_kbps: Number(ulKbps) || 10240,
          priority: 8,
        }),
      });
      setProfName("");
      await load();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to save profile");
    }
  };

  return (
    <>
      <Card padding="md">
        <CardHeader><CardTitle>Add Subscriber / QoS Profile</CardTitle></CardHeader>
        <CardContent>
          <div className="noc-form">
            <label className="noc-field">
              <span>Username</span>
              <Input size="sm" value={username} onChange={(e) => setUsername(e.target.value)} placeholder="pppoe-user-01" />
            </label>
            <label className="noc-field">
              <span>Password</span>
              <Input size="sm" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
            </label>
            <label className="noc-field">
              <span>Download (kbps)</span>
              <Input size="sm" value={dlKbps} onChange={(e) => setDlKbps(e.target.value)} />
            </label>
            <label className="noc-field">
              <span>Upload (kbps)</span>
              <Input size="sm" value={ulKbps} onChange={(e) => setUlKbps(e.target.value)} />
            </label>
            <Button size="sm" onClick={() => void saveSubscriber()}>Save Subscriber</Button>
          </div>
          <div className="noc-row" style={{ marginTop: 10 }}>
            <Input size="sm" value={profName} onChange={(e) => setProfName(e.target.value)} placeholder="Profile name (e.g. Home-20M)" />
            <Button size="sm" variant="outline" onClick={() => void saveProfile()}>Create Profile</Button>
          </div>
        </CardContent>
      </Card>
      <Card padding="md">
        <CardHeader><CardTitle>Bandwidth Profiles ({profiles.length})</CardTitle></CardHeader>
        <CardContent>
          <div className="noc-row">
            {profiles.map((p) => (
              <Badge key={p.id} variant="cyan">{p.name}: {p.upload_kbps}k/{p.download_kbps}k</Badge>
            ))}
          </div>
        </CardContent>
      </Card>
      <Card padding="md">
        <CardHeader><CardTitle>Subscribers ({subs.length})</CardTitle></CardHeader>
        <CardContent>
          <div className="noc-table-wrap">
            <table className="noc-table">
              <thead>
                <tr><th>Username</th><th>Type</th><th>Rate (UL/DL)</th><th>Quota Used</th><th>Status</th></tr>
              </thead>
              <tbody>
                {subs.map((s) => (
                  <tr key={s.id}>
                    <td>{s.username}</td>
                    <td>{s.connection_type}</td>
                    <td>{s.upload_kbps}k / {s.download_kbps}k</td>
                    <td>{formatBytes(s.quota_used_bytes)}{s.quota_bytes > 0 ? ` / ${formatBytes(s.quota_bytes)}` : ""}</td>
                    <td><Badge variant={s.status === "active" ? "success" : "warning"}>{s.status}</Badge></td>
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
