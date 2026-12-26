/** @type {import('next').NextConfig} */
const nextConfig = {
  poweredByHeader: false,
  ...(process.env.NETFUSION_BUILD_STANDALONE === "1" ? {
    output: "standalone",
    // Desktop has no next/image usage; native image optimization is unnecessary.
    // Next's supported flag makes /_next/image unavailable and preserves
    // normal static images. Keep the optional sharp/libvips binaries out of
    // this redistributable deployment rather than shipping those dependencies.
    images: { unoptimized: true },
    outputFileTracingExcludes: { "/*": ["./node_modules/sharp/**", "./node_modules/@img/sharp-*/**"] },
  } : {}),
  // Next 15.5.31 promotes immutable prerender seeds into scoped
  // .next/server/route-cache files when disk flushing is enabled. That
  // mutates the verified desktop deployment during ordinary /login and
  // favicon requests. Keep the framework's bounded in-memory ISR cache,
  // but do not write generated route responses into the immutable build.
  // The pinned framework passes this setting to FileSystemCache.flushToDisk;
  // both writes and seed promotion honor it. Never exclude .next/server
  // or trust unexpected cache bytes in the desktop integrity receipt.
  experimental: { isrFlushToDisk: false },
  async headers() {
    return [
      { source: "/:path*", headers: [
        { key: "X-Frame-Options", value: "DENY" },
        { key: "X-Content-Type-Options", value: "nosniff" },
        { key: "Referrer-Policy", value: "no-referrer" },
        { key: "Content-Security-Policy", value: "frame-ancestors 'none'; base-uri 'self'; object-src 'none'; form-action 'self'" },
        { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
      ] },
      ...["/api/:path*", "/dashboard/:path*", "/invite/:path*"].map(source => ({source,headers:[{key:"Cache-Control",value:"private, no-store"}]})),
    ];
  },
  // @react-pdf/renderer uses canvas and other Node-only APIs.
  // Mark it as external so webpack doesn't try to bundle it for the browser.
  webpack: (config, { isServer }) => {
    if (isServer) {
      return config;
    }
    // Client bundle: tell webpack to ignore these Node-only packages
    config.resolve.fallback = {
      ...config.resolve.fallback,
      canvas: false,
      fs: false,
      stream: false,
      zlib: false,
    };
    return config;
  },

  serverExternalPackages: ["@react-pdf/renderer", "netfusion-report-runtime"],
};

export default nextConfig;
