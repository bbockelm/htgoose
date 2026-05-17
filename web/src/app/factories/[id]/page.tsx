// Server entry for the factory detail dynamic route. Same SPA-export
// pattern as /groups/[id]/: emit a single placeholder, defer the real
// id parsing to the client component (window.location.pathname).

import FactoryDetailClient from "./FactoryDetailClient";

export function generateStaticParams() {
  return [{ id: "_" }];
}

export const dynamicParams = false;

export default function Page() {
  return <FactoryDetailClient />;
}
