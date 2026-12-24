// The app shell: the header and the page the URL names.
import { getOverview } from "./api/client";
import { Header } from "./components/Header";
import type { Overview } from "./api/types";
import { useApi, useMe, type ApiState } from "./data";
import { AddressPage } from "./pages/Address";
import { FindingsPage } from "./pages/Findings";
import { HostPage } from "./pages/Host";
import { HostsPage } from "./pages/Hosts";
import { MutePage } from "./pages/Mute";
import { NetworkPage } from "./pages/Network";
import { OverviewPage } from "./pages/Overview";
import { ProductPage } from "./pages/Product";
import { SoftwarePage } from "./pages/Software";
import { VulnPage } from "./pages/Vuln";
import { Link, usePageTitle, useRoute, type Route } from "./router";

function NotFound() {
  usePageTitle("Not found");
  return (
    <>
      <h1 className="title">Page not found</h1>
      <p className="text-muted">
        <Link to="/">Back to the overview</Link>
      </p>
    </>
  );
}

export function App() {
  const route = useRoute();
  // The header, the overview, software and the findings filters share one
  // overview.
  const overview = useApi(getOverview, []);
  const me = useMe();
  return (
    <div className="min-h-screen">
      <Header route={route} overview={overview.data} name={me.data?.name} />
      <main className="page">
        <Page route={route} overview={overview} />
      </main>
    </div>
  );
}

function Page({
  route,
  overview,
}: {
  route: Route;
  overview: ApiState<Overview>;
}) {
  switch (route.name) {
    case "overview":
      return <OverviewPage state={overview} />;
    case "findings":
      return <FindingsPage query={route.query} overview={overview} />;
    case "software":
      return <SoftwarePage state={overview} />;
    case "network":
      return <NetworkPage />;
    case "address":
      return <AddressPage key={route.subject} subject={route.subject} />;
    case "product":
      return <ProductPage key={route.id} id={route.id} />;
    case "vuln":
      return <VulnPage key={route.id} id={route.id} />;
    case "mute":
      return <MutePage token={route.token} />;
    case "hosts":
      return <HostsPage />;
    case "host":
      return <HostPage key={route.id} id={route.id} />;
    default:
      return <NotFound />;
  }
}
