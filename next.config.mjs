export default (phase) => ({
  devIndicators: false,
  agentRules: false,
  experimental: { agentUpgrade: false },
  outputFileTracingRoot: process.cwd(),
  ...(phase === "phase-development-server"
    ? {
        async rewrites() {
          return ["config", "check", "batch"].map((route) => ({
            source: `/api/${route}`,
            destination: `http://127.0.0.1:8342/api/${route}`,
          }));
        },
      }
    : { output: "export" }),
});
