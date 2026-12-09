import { useEffect, useState } from "react";
import { Badge } from "@moonwitness/ui/components/badge";
import { Button } from "@moonwitness/ui/components/button";
import { Card, CardContent, CardHeader, CardTitle } from "@moonwitness/ui/components/card";
import { Input } from "@moonwitness/ui/components/input";
import { apiRequest } from "../api";
import type { Voucher } from "../types";

export function VouchersPage({ onError }: { readonly onError: (msg: string) => void }) {
  const [vouchers, setVouchers] = useState<Voucher[]>([]);
  const [pkg, setPkg] = useState("hotspot-2h");
  const [count, setCount] = useState("5");
  const [rateLimit, setRateLimit] = useState("5120k/10240k");
  const [redeemCode, setRedeemCode] = useState("");

  const load = async () => {
    try {
      const res = await apiRequest<{ items: Voucher[] }>("/api/v1/vouchers");
      setVouchers(res.items);
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to load vouchers");
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const generate = async () => {
    try {
      await apiRequest<{ items: Voucher[] }>("/api/v1/vouchers", {
        method: "POST",
        body: JSON.stringify({
          package_name: pkg,
          count: Number(count) || 5,
          time_limit_secs: 7200,
          mikrotik_rate_limit: rateLimit,
          amount_idr: 5000,
        }),
      });
      await load();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to generate vouchers");
    }
  };

  const redeem = async () => {
    try {
      await apiRequest<{ voucher: Voucher }>("/api/v1/vouchers/redeem", {
        method: "POST",
        body: JSON.stringify({ code: redeemCode }),
      });
      setRedeemCode("");
      await load();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to redeem voucher");
    }
  };

  return (
    <>
      <Card padding="md">
        <CardHeader><CardTitle>Prepaid Hotspot Vouchers</CardTitle></CardHeader>
        <CardContent>
          <div className="noc-form">
            <label className="noc-field">
              <span>Package</span>
              <Input size="sm" value={pkg} onChange={(e) => setPkg(e.target.value)} />
            </label>
            <label className="noc-field">
              <span>Count</span>
              <Input size="sm" value={count} onChange={(e) => setCount(e.target.value)} />
            </label>
            <label className="noc-field">
              <span>Rate Limit</span>
              <Input size="sm" value={rateLimit} onChange={(e) => setRateLimit(e.target.value)} />
            </label>
            <Button size="sm" onClick={() => void generate()}>Generate Batch</Button>
          </div>
          <div className="noc-row" style={{ marginTop: 10 }}>
            <Input size="sm" value={redeemCode} onChange={(e) => setRedeemCode(e.target.value)} placeholder="MW-XXXXXXXX" />
            <Button size="sm" variant="outline" onClick={() => void redeem()}>Redeem Code</Button>
          </div>
        </CardContent>
      </Card>
      <Card padding="md">
        <CardHeader><CardTitle>Voucher Inventory ({vouchers.length})</CardTitle></CardHeader>
        <CardContent>
          <div className="noc-table-wrap">
            <table className="noc-table">
              <thead>
                <tr><th>Code</th><th>Package</th><th>Rate Limit</th><th>Duration</th><th>Status</th><th>Redeemed By</th></tr>
              </thead>
              <tbody>
                {vouchers.map((v) => (
                  <tr key={v.code}>
                    <td><code>{v.code}</code></td>
                    <td>{v.package_name}</td>
                    <td>{v.mikrotik_rate_limit}</td>
                    <td>{Math.round(v.time_limit_secs / 60)}m</td>
                    <td><Badge variant={v.redeemed ? "default" : "success"}>{v.status}</Badge></td>
                    <td>{v.redeemed_by || "-"}</td>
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
