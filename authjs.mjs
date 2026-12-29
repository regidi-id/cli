import { customFetch } from "@auth/core";
import { agent, createClient } from "@regidi-id/sdk/server";
export function regidi() {
  const client = createClient();
  return {
    id: "regidi",
    name: "Regidi-ID",
    type: "oidc",
    issuer: client.issuer,
    clientId: client.clientId,
    client: { token_endpoint_auth_method: "none", id_token_signed_response_alg: "RS256" },
    authorization: { params: { scope: "openid" } },
    checks: ["state", "pkce", "nonce"],
    [customFetch]: client.authFetch,
    profile(p) {
      const { sub, level } = agent(p);
      return { id: sub, name: sub, level, email: null };
    },
  };
}
