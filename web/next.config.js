/** @type {import('next').NextConfig} */
const nextConfig = {
  // Static export so the bundle can be served from the Go binary's
  // embed.FS. The Makefile's `make build-frontend` runs `next build`
  // and copies `out/` into ../internal/httpserver/webui/dist/.
  output: 'export',
  // Defensively trail-slash so static dirs (e.g. /groups/) resolve to
  // /groups/index.html under the SPA handler.
  trailingSlash: true,
  images: { unoptimized: true },
};

module.exports = nextConfig;
