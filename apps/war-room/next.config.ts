import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  transpilePackages: ["@morphflag/sdk"],
  output: "standalone",
};

export default nextConfig;
