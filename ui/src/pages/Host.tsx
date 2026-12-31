// A host: what its agent reported last, the containers it saw running and the
// packages it saw installed, each with the product the watchlist assigns.
import { Fragment, type ReactNode } from "react";

import { getHost } from "../api/client";
import type {
  AlsoRow,
  HostDetail,
  HostImageRow,
  HostPackageRow,
  ProductRef,
  VersionSource,
} from "../api/types";
import { Cell } from "../components/Cell";
import { Empty, SkeletonRows } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import { isNotFound, NotFound } from "../components/NotFound";
import { RelTime } from "../components/RelTime";
import { useApi } from "../data";
import { Link, sep, usePageTitle } from "../router";
import { HostStateText, platform } from "./Hosts";

const dash = <span className="text-faint">{"—"}</span>;

function productLink(product: ProductRef) {
  return (
    <Link className="pname" to={`/p/${encodeURIComponent(product.id)}`}>
      {product.name}
    </Link>
  );
}

// AlsoLine is a further product the container feeds, with its version on the
// same line: split over the Product and Version cells, the pair would drift
// apart on a phone card.
function AlsoLine({ a }: { a: AlsoRow }) {
  const hint = sourceHint[a.versionSource];
  return (
    <span className="l2">
      {productLink(a.product)} <span className="ver">{a.version}</span>
      {hint && (
        <>
          {sep}
          {hint}
        </>
      )}
    </span>
  );
}

function ProductCell({
  product,
  also,
}: {
  product: ProductRef | null;
  also?: AlsoRow[];
}) {
  return (
    <Cell label="Product">
      {product ? (
        productLink(product)
      ) : (
        <span className="text-faint whitespace-nowrap">not assigned</span>
      )}
      {also?.map((a) => (
        <AlsoLine key={a.product.id} a={a} />
      ))}
    </Cell>
  );
}

function Meta({ d }: { d: HostDetail }) {
  const h = d.host;
  const parts: ReactNode[] = [<HostStateText key="state" state={h.state} />];
  if (h.lastSeen) {
    parts.push(
      <span key="seen">
        last report <RelTime at={h.lastSeen} />
      </span>,
    );
  }
  if (h.agentVersion) parts.push(`agent ${h.agentVersion}`);
  const os = platform(h);
  if (os) parts.push(os);
  return (
    <span className="l2 mt-1.5">
      {parts.map((p, i) => (
        <Fragment key={i}>
          {i > 0 && sep}
          {p}
        </Fragment>
      ))}
    </span>
  );
}

// sourceHint names where a version came from when it is not the image tag.
const sourceHint: Partial<Record<VersionSource, string>> = {
  label: "from label",
  env: "from variable",
  digest: "from digest",
};

function ImageVersion({ im }: { im: HostImageRow }) {
  switch (im.status) {
    case "assigned": {
      const hint = sourceHint[im.versionSource];
      return (
        <>
          <span className="ver">{im.version}</span>
          {hint && <span className="l2 whitespace-nowrap">{hint}</span>}
        </>
      );
    }
    case "version-unknown":
      return <span className="warn-t whitespace-nowrap">version unknown</span>;
    default:
      return dash;
  }
}

function ImagesTable({ images }: { images: HostImageRow[] }) {
  return (
    <div className="panel">
      <table className="t t-cards">
        <thead>
          <tr>
            <th>Container</th>
            <th>Image</th>
            <th>Product</th>
            <th>Version</th>
            <th>Last seen</th>
          </tr>
        </thead>
        <tbody>
          {images.map((im) => (
            <tr key={`${im.runtime}/${im.socket}/${im.container}`}>
              <Cell className="cell-head">
                {im.container}
                {(im.runtime || im.composeProject) && (
                  <span className="l2">
                    {im.runtime}
                    {im.runtime && im.composeProject && " · "}
                    {im.composeProject && (
                      <span title="Compose project">{im.composeProject}</span>
                    )}
                  </span>
                )}
              </Cell>
              <Cell label="Image" className="cell-wide">
                <span className="code" title={im.image}>
                  {im.image}
                </span>
                {im.digest && (
                  <span className="l2 code" title={im.digest}>
                    {im.digest.slice(0, 19)}
                  </span>
                )}
              </Cell>
              <ProductCell product={im.product} also={im.also} />
              <Cell label="Version">
                <ImageVersion im={im} />
              </Cell>
              <Cell label="Last seen" className="whitespace-nowrap">
                <RelTime at={im.lastSeen} />
              </Cell>
            </tr>
          ))}
        </tbody>
      </table>
      {images.length === 0 && <Empty>No containers reported.</Empty>}
    </div>
  );
}

function PackagesTable({ packages }: { packages: HostPackageRow[] }) {
  return (
    <div className="panel">
      <table className="t t-cards">
        <thead>
          <tr>
            <th>Ecosystem</th>
            <th>Name</th>
            <th>Version</th>
            <th>Product</th>
          </tr>
        </thead>
        <tbody>
          {packages.map((p) => (
            <tr key={`${p.ecosystem}/${p.name}/${p.version}`}>
              <Cell label="Ecosystem">{p.ecosystem}</Cell>
              <Cell className="cell-head">
                <span className="code">{p.name}</span>
              </Cell>
              <Cell label="Version">
                {p.version ? <span className="ver">{p.version}</span> : dash}
              </Cell>
              <ProductCell product={p.product} />
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Loading() {
  return (
    <div className="panel">
      <table className="t">
        <tbody>
          <SkeletonRows cols={5} rows={3} />
        </tbody>
      </table>
    </div>
  );
}

export function HostPage({ id }: { id: string }) {
  const { data, error, reload } = useApi(async () => getHost(id), [id]);
  const missing = !data && isNotFound(error);
  const name = data?.host.name ?? id;
  usePageTitle(missing ? "Not found" : name);
  if (missing) return <NotFound what="host" />;

  return (
    <>
      <div className="crumb">
        <Link to="/hosts">Hosts</Link> / {name}
      </div>
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      <h1 className="title">{name}</h1>
      {data && <Meta d={data} />}
      {data?.host.error && (
        <div role="status" className="error-note">
          <span>
            Collection error: <span className="code">{data.host.error}</span>
          </span>
        </div>
      )}

      <h2 className="h2">
        Containers <small>what the agent saw running</small>
      </h2>
      {data ? <ImagesTable images={data.images} /> : <Loading />}

      {data && data.packages.length > 0 && (
        <>
          <h2 className="h2">
            Packages <small>what the agent saw installed</small>
          </h2>
          <PackagesTable packages={data.packages} />
        </>
      )}
    </>
  );
}
