import { usePageTitle } from "../router";

export function MutePage({ token }: { token: string }) {
  usePageTitle("Mute");
  return <h1 className="title">{token}</h1>;
}
