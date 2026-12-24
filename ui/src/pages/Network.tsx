// The network page: the watched addresses, domains and subnets.
import { usePageTitle } from "../router";

export function NetworkPage() {
  usePageTitle("Network");
  return <h1 className="title">Network</h1>;
}
