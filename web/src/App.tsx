import { useState } from "react";
import { Alert, AlertDescription } from "@moonwitness/ui/components/alert";
import { Badge } from "@moonwitness/ui/components/badge";
import { Button } from "@moonwitness/ui/components/button";
import { OverviewPage } from "./pages/OverviewPage";
import { NasPage } from "./pages/NasPage";
import { SubscribersPage } from "./pages/SubscribersPage";
import { SessionsPage } from "./pages/SessionsPage";
import { VouchersPage } from "./pages/VouchersPage";
import { FttxOutagesPage } from "./pages/FttxOutagesPage";

type NocTab = "overview" | "nas" | "subscribers" | "sessions" | "vouchers" | "fttx";

const TABS: readonly { id: NocTab; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "nas", label: "NAS Fleet" },
  { id: "subscribers", label: "Subscribers & Profiles" },
  { id: "sessions", label: "Active Sessions" },
  { id: "vouchers", label: "Vouchers" },
  { id: "fttx", label: "FTTx & Outages" },
];

export function App() {
  const [tab, setTab] = useState<NocTab>("overview");
  const [error, setError] = useState<string | null>(null);

  return (
    <div className="noc-shell" data-skin="moonwitness-compact" data-theme="dark">
      <header className="noc-header">
        <div className="noc-brand">
          <Badge variant="primary">RADIUS</Badge>
          <span>mw-isp NOC Console</span>
        </div>
        <div className="noc-row">
          <Badge variant="cyan">Go 1.27 ToughRADIUS</Badge>
          <Badge variant="default">UDP 1812 / 1813 / 3799</Badge>
        </div>
      </header>
      <nav className="noc-nav" aria-label="NOC sections">
        {TABS.map((t) => (
          <Button
            key={t.id}
            size="sm"
            variant={tab === t.id ? "default" : "ghost"}
            onClick={() => {
              setError(null);
              setTab(t.id);
            }}
          >
            {t.label}
          </Button>
        ))}
      </nav>
      <main className="noc-main">
        {error && (
          <Alert variant="destructive" onDismiss={() => setError(null)}>
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        {tab === "overview" && <OverviewPage onError={setError} />}
        {tab === "nas" && <NasPage onError={setError} />}
        {tab === "subscribers" && <SubscribersPage onError={setError} />}
        {tab === "sessions" && <SessionsPage onError={setError} />}
        {tab === "vouchers" && <VouchersPage onError={setError} />}
        {tab === "fttx" && <FttxOutagesPage onError={setError} />}
      </main>
    </div>
  );
}
