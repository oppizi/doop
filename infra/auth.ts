// Sign-in with Oppizi: doop's registration on the Oppizi authorization server (oppizi-auth), declared here.
// oppizi-auth has no Pulumi provider and its policy manifest does not carry clients or sign-in grants, so the
// application, client and grants are created in its console (Applications › Doop); this file is the record of
// what must exist there, feeds doop's OIDC_* settings, and verifyOppiziAuth() fails `pulumi up` when the
// console no longer matches it. People are granted in the console (Applications › Doop › Sign-in access).

export interface OppiziAuthRegistration {
  /** OIDC issuer; its discovery document is `${issuer}/.well-known/openid-configuration`. */
  issuer: string;
  /** Console: Applications › Register application. */
  application: {
    slug: string;
    name: string;
    /** RFC 8707 resource: the `aud` of doop's access tokens. */
    resource: string;
    kind: 'first_party';
    /** "Require an entitlement" on: only people granted under Sign-in access (and platform admins) get in. */
    requireEntitlement: true;
    /** "Only these roles". */
    allowedRoles: ReadonlyArray<string>;
  };
  /** Console: OAuth clients › New client. Public, PKCE, no secret. */
  client: {
    id: string;
    name: string;
    redirectUri: string;
    allowedScopes: ReadonlyArray<string>;
  };
  /** Requested at sign-in (doop's own OIDC_SCOPES default); openid/email/profile need no client scope. */
  scopes: ReadonlyArray<string>;
  /** Label of the button on doop's login page. */
  providerName: string;
}

export const oppiziAuthRegistration = (o: {
  issuer: string;
  clientId: string;
  domain: string;
  slug: string;
  providerName: string;
}): OppiziAuthRegistration => ({
  issuer: o.issuer.replace(/\/$/, ''),
  application: {
    slug: o.slug,
    name: 'Doop',
    resource: `https://${o.domain}`,
    kind: 'first_party',
    requireEntitlement: true,
    allowedRoles: ['ADMIN', 'EMPLOYEE'],
  },
  client: {
    id: o.clientId,
    name: 'Doop',
    // better-auth 1.6's genericOAuth callback, which doop still sends (server/auth.ts, ssoRedirectUri).
    redirectUri: `https://${o.domain}/api/auth/oauth2/callback/oidc`,
    allowedScopes: [o.slug],
  },
  scopes: ['openid', 'email', 'profile'],
  providerName: o.providerName,
});

// doop requires OIDC_CLIENT_SECRET; the client is public (PKCE), so the issuer ignores this placeholder.
const PKCE_PLACEHOLDER = 'public-pkce-client';

/** doop's OIDC_* settings for the task definition. */
export const oidcEnvironment = (r: OppiziAuthRegistration) => [
  { name: 'OIDC_ISSUER', value: r.issuer },
  { name: 'OIDC_CLIENT_ID', value: r.client.id },
  { name: 'OIDC_CLIENT_SECRET', value: PKCE_PLACEHOLDER },
  { name: 'OIDC_PROVIDER_NAME', value: r.providerName },
];

/**
 * Read-only drift check against the live issuer, no credential needed:
 *  - discovery names this issuer, offers openid and S256 PKCE;
 *  - the client exists with this redirect URI: /oauth/authorize answers 200 (its login page) for a known
 *    client and registered redirect, 400 for an unknown client or an unregistered redirect.
 * The sign-in rule and grants are console-only and not checked here.
 */
export async function verifyOppiziAuth(r: OppiziAuthRegistration): Promise<string> {
  const fail = (why: string): never => {
    throw new Error(`oppizi-auth registration drifted from infra/auth.ts: ${why}`);
  };

  const discovery = await fetch(`${r.issuer}/.well-known/openid-configuration`);
  if (!discovery.ok) fail(`discovery answered ${discovery.status}`);
  const meta = (await discovery.json()) as Record<string, unknown>;
  if (meta.issuer !== r.issuer) fail(`discovery issuer is ${String(meta.issuer)}, not ${r.issuer}`);
  const has = (key: string, value: string) => Array.isArray(meta[key]) && (meta[key] as unknown[]).includes(value);
  if (!has('scopes_supported', 'openid')) fail('issuer does not offer the openid scope');
  if (!has('code_challenge_methods_supported', 'S256')) fail('issuer does not offer S256 PKCE');

  const authorize = new URL(String(meta.authorization_endpoint));
  authorize.search = new URLSearchParams({
    response_type: 'code',
    client_id: r.client.id,
    redirect_uri: r.client.redirectUri,
    scope: r.scopes.join(' '),
    state: 'pulumi-drift-check',
    // RFC 7636 appendix B test challenge: a syntactically valid S256 challenge nobody will redeem.
    code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    code_challenge_method: 'S256',
  }).toString();
  const res = await fetch(authorize, { redirect: 'manual' });
  if (res.status === 400) fail(`client ${r.client.id} is missing, disabled, or lacks redirect URI ${r.client.redirectUri}`);
  if (res.status !== 200) fail(`/oauth/authorize answered ${res.status} for client ${r.client.id}`);

  return `client ${r.client.id} → ${r.client.redirectUri}`;
}
