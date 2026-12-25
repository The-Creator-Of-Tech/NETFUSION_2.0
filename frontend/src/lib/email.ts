// SMTP integration intentionally disabled in the private pilot.
export async function sendInviteEmail(_opts: unknown): Promise<void> {
  throw new Error("SMTP delivery unavailable; share the owner-visible invitation link instead.");
}
