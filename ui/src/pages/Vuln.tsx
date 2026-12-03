import { usePageTitle } from "../router";

export function VulnPage({ id }: { id: string }) {
  usePageTitle(id);
  return <h1 className="title">{id}</h1>;
}
