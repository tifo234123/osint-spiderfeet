import path from "node:path";
import { fileURLToPath } from "node:url";
import type { NextConfig } from "next";

const here = path.dirname(fileURLToPath(import.meta.url));

const nextConfig: NextConfig = {
  // Standalone tracing symlinks into the pnpm store, which Windows refuses without
  // Developer Mode. The image and CI build on Linux, where standalone is always on.
  output: process.platform === "win32" ? undefined : "standalone",
  // Trace from the workspace root so the standalone bundle carries packages/shared-ts.
  outputFileTracingRoot: path.join(here, "../.."),
  transpilePackages: ["@sentinelforge/shared-ts"],
  reactStrictMode: true,
  poweredByHeader: false,
};

export default nextConfig;
