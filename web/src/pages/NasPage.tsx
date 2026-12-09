import { useEffect, useState } from "react";
import { Badge } from "@moonwitness/ui/components/badge";
import { Button } from "@moonwitness/ui/components/button";
import { Card, CardContent, CardHeader, CardTitle } from "@moonwitness/ui/components/card";
import { Input } from "@moonwitness/ui/components/input";
import { apiRequest } from "../api";
import type { NasDevice } from "../types";

export function NasPage({ onError }: { readonly onError: (msg: string) => void }) {
  const [items, setItems] = useState<NasDevice[]>([]);
  const [name, setName] = useState("");
  const [ip, setIp] = useState("");
  const [secret, setSecret] = useState("");
  const [vendor, setVendor] = useState("mikrotik");
  const [towerId, setTowerId] = useState("");
  const [rscOut, setRscOut] = useState("");

  const load = async () => {
    try {
      const res = await apiRequest<{ items: NasDevice[] }>("/api/v1/nas");
      setItems(res.items);
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to load NAS fleet");
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const saveNas = async () => {
    try {
      await apiRequest<NasDevice>("/api/v1/nas", {
        method: "POST",
        body: JSON.stringify({
          name: name || ip,
          ip_address: ip,
          secret,
          vendor,
          coa_port: 3799,
          tower_id: towerId,
          enabled: true,
        }),
      });
      setName("");
      setIp("");
      setSecret("");
      await load();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to save NAS");
    }
  };

  const generateRsc = async (nasIp: string) => {
    try {
      const res = await apiRequest<{ script: string }>("/api/v1/nas/mikrotik-rsc", {
        method: "POST",
        body: JSON.stringify({
          routeros_version: "v7",
          radius_server: nasIp || "10.200.0.1",
          shared_secret: "changeme-secret",
        }),
      });
      setRscOut(res.script);
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to generate .rsc");
    }
  };

  const removeNas = async (id: number) => {
    try {
      await apiRequest<{ deleted: boolean }>(`/api/v1/nas/${id}`, { method: "DELETE" });
      await load();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to delete NAS");
    }
  };

  return (
    <>
      <Card padding="md">
        <CardHeader>
          <CardTitle>Register NAS Client</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="noc-form">
            <label className="noc-field">
              <span>Name</span>
              <Input size="sm" value={name} onChange={(e) => setName(e.target.value)} placeholder="POP-JKT-01" />
            </label>
            <label className="noc-field">
              <span>IP Address</span>
              <Input size="sm" value={ip} onChange={(e) => setIp(e.target.value)} placeholder="10.200.0.10" />
            </label>
            <label className="noc-field">
              <span>RADIUS Secret</span>
              <Input size="sm" type="password" value={secret} onChange={(e) => setSecret(e.target.value)} placeholder="shared-secret" />
            </label>
            <label className="noc-field">
              <span>Vendor (mikrotik/cisco/huawei)</span>
              <Input size="sm" value={vendor} onChange={(e) => setVendor(e.target.value)} />
            </label>
            <label className="noc-field">
              <span>Tower ID</span>
              <Input size="sm" value={towerId} onChange={(e) => setTowerId(e.target.value)} placeholder="TWR-01" />
            </label>
            <Button size="sm" onClick={() => void saveNas()}>Save NAS</Button>
          </div>
        </CardContent>
      </Card>
      <Card padding="md">
        <CardHeader>
          <CardTitle>NAS Fleet ({items.length})</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="noc-table-wrap">
            <table className="noc-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>IP</th>
                  <th>Vendor</th>
                  <th>CoA Port</th>
                  <th>Tower</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {items.map((n) => (
                  <tr key={n.id}>
                    <td>{n.name}</td>
                    <td>{n.ip_address}</td>
                    <td><Badge variant="cyan">{n.vendor}</Badge></td>
                    <td>{n.coa_port}</td>
                    <td>{n.tower_id || "-"}</td>
                    <td><Badge variant={n.enabled ? "success" : "default"}>{n.enabled ? "enabled" : "disabled"}</Badge></td>
                    <td className="noc-row">
                      <Button size="xs" variant="outline" onClick={() => void generateRsc(n.ip_address)}>.rsc</Button>
                      <Button size="xs" variant="destructive" onClick={() => void removeNas(n.id)}>Remove</Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {rscOut && (
            <div style={{ marginTop: 12 }}>
              <pre className="noc-code">{rscOut}</pre>
            </div>
          )}
        </CardContent>
      </Card>
    </>
  );
}
