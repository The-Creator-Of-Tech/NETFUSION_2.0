// Called at startup from the root layout (server-side).
// Throws with a clear message if required vars are missing.

const REQUIRED = [
  { key: "DATABASE_URL",    desc: "MySQL connection string" },

];

const OPTIONAL = [
  { key: "NETFUSION_BACKEND_URL", desc: "Private collector endpoint" },
];

export function validateEnv() {
  const missing: string[] = [];
  for (const { key, desc } of REQUIRED) {
    if (!process.env[key]) missing.push(`  • ${key} — ${desc}`);
  }
  if (!(process.env.AUTH_SECRET || process.env.NEXTAUTH_SECRET)) missing.push("  • AUTH_SECRET — Auth.js signing secret");
  if (missing.length > 0) {
    throw new Error(
      `\n\n❌ NetFusion: Missing required environment variables:\n${missing.join("\n")}\n\nCheck your .env file.\n`
    );
  }
  for (const { key, desc } of OPTIONAL) {
    if (!process.env[key]) {
      console.warn(`[NetFusion] Optional env var not set: ${key} (${desc})`);
    }
  }
}
