/** @type {import('next').NextConfig} */
const nextConfig = {
  poweredByHeader: false,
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

  serverExternalPackages: ["@react-pdf/renderer"],
};

export default nextConfig;
