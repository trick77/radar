import { usePageTitle } from "../router";

export function ProductPage({ id }: { id: string }) {
  usePageTitle(id);
  return <h1 className="title">{id}</h1>;
}
