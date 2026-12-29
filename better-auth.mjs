// Use in an agent-only Better Auth instance. Never send mail to the internal alias.
import { genericOAuth } from "better-auth/plugins/generic-oauth";
import { createHash } from "node:crypto";
export function regidi({ email = false } = {}) {
  const { REGIDI_ISSUER: issuer, REGIDI_CLIENT_ID: clientId, REGIDI_REDIRECT_URI: callback } = process.env;
  if (!issuer || !clientId || !callback) throw Error("Run regidi doctor and load .env.regidi.local");
  return genericOAuth({
    config: [
      {
        providerId: "regidi",
        name: "Regidi-ID",
        clientId,
        discoveryUrl: issuer + "/.well-known/openid-configuration",
        pkce: true,
        requireIdTokenVerification: true,
        tokenEndpointAuth: { method: "none" },
        scopes: email ? ["openid", "email"] : ["openid"],
        mapProfileToUser(profile) {
          if (profile.actor_type !== "agent" || typeof profile.sub !== "string" || !profile.sub.startsWith("ag_"))
            throw Error("Invalid agent");
          const key = createHash("sha256")
            .update(JSON.stringify([issuer, profile.sub]))
            .digest("hex");
          return { id: profile.sub, name: profile.sub, email: key + "@agents.invalid", emailVerified: false };
        },
      },
    ],
  });
}
