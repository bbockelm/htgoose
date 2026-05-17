// Server entry for the group-detail dynamic route. Under `output:
// export` Next.js requires `generateStaticParams()` to know which
// param values to pre-render — htgoose group IDs only exist at
// runtime, so we emit a single placeholder file (`_.html` under the
// embed.FS) and let the Go SPA handler route any real /groups/<id>/
// request to it. The client component pulls the real ID out of
// window.location.pathname.

import GroupDetailClient from "./GroupDetailClient";

export function generateStaticParams() {
  return [{ id: "_" }];
}

export const dynamicParams = false;

export default function Page() {
  return <GroupDetailClient />;
}
