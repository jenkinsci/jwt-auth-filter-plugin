# jwt-auth-filter-plugin

This plugin include a request filter to validate a JWT tokens passed as Bearer token in Authorization header.

It is useful for API access when token is obtained via an identity provider and already contains the correct audience (For example via a Token Exchange (RFC 8693))

This is not a security realm plugin, but it set a user principal and authorities to the security context, so it can be used in combination with other security realm plugins that perform user login on Jenkins UI and authenticate via session cookies.

This plugin only cares about 'Bearer' token in the `Authorization` header that are JWTs.

By default, if validation fails, the filter ignores the token and lets the request continue to other filters.
When `protectedResources` are configured with per-resource metadata, a dedicated challenge filter adds:

```text
WWW-Authenticate: Bearer resource_metadata="<jenkins-root>/.well-known/oauth-protected-resource/<resource-path>"
```

for exact-match protected resource paths when no bearer token is present.

This means "HTTP basic authentication" is still possible (via username/password or username/api-token).

The plugin exposes `/.well-known/oauth-protected-resource/<resource-path>` with OAuth 2.0 Protected Resource Metadata (RFC 9728), resolved from the exact protected resource path.

## Getting started

Install the plugin and configure the JWKS and allowed audience in the 'Security' section.

By default the filter is applied to the following path: `/**/api/**` to only only API access (XML/JSON).

This can be adapted, assuming you have a plugin that expose '/mcp' endpoint. You can extend the filter to `/**/api/**,/mcp/**` to also protect the '/mcp' endpoint.

![config](docs/config.png)

Protected resources (RFC 9728) are optional and depends if you only validate JWT token or have a client that perform the authorization code flow and need to discover the authorization server metadata and supported scopes.

![protected resource](docs/protected_resource.png)

Adding a protected resource will

Return 401 with `WWW-Authenticate: Bearer resource_metadata="<jenkins-root>/.well-known/oauth-protected-resource/<resource>"` for unauthenticated requests to `/<resource>` endpoint. Requests already authenticated by Jenkins (for example HTTP basic authentication with username/api-token) are not challenged.

Querying the `/.well-known/oauth-protected-resource/<resource>` endpoint will return the protected resource metadata with the configured authorization server and supported scopes.

Example response:

```json
{
  "authorization_server": "https://auth.example.com",
  "resource": "http://localhost:8080/jenkins/mcp-server/mcp"
  "scopes_supported": [
    "mcp:read",
    "mcp:write"
  ]
}
```

Or via JCasC

```yaml
security:
  jwtBearer:
    protectedResources:
      - path: "/mcp"
        authorizationServer: "https://auth.example.com"
        scopesSupported:
          - "mcp:read"
          - "mcp:write"
      - path: "/me"
        authorizationServer: "https://auth2.example.com"
    issuers:
      - jwksUrl: "https://keycloak-casc-test.example.com/realms/jenkins/protocol/openid-connect/certs"
        allowedAudience: "jenkins-casc-test2"
        protectedPaths: "/mcp/**"
      - jwksUrl: "https://keycloak-casc-test.other.com/realms/jenkins/protocol/openid-connect/certs"
        allowedAudience: "jenkins-casc-test2"
        protectedPaths: "/**/api/**"
        usernameClaim: "sub"
        nameClaim: "full_name"
        emailClaim: "mail"
        groupsClaim: "roles"
```

In the Jenkins UI, `Scopes supported` is a comma-separated string (for example:
`openid,profile,email,roles,offline_access`) and is returned as
`"scopes_supported":[...]` in the protected resource metadata response.

The groups claim (`groupsClaim`, `groups` by default) can be missing, a string (one group) or a list of strings.
Each token gets the `authenticated` authority. If the groups claim has an other type, or a list item is not a string, the plugin ignores the token.

## Bearer access tokens

Set `expectedIssuer` to match the JWT `iss` claim exactly, including any realm path.
This setting works independently of the audience check.

For providers such as Keycloak that put `typ: Bearer` in the token payload,
enable **Require a Bearer access token** on the issuer. For example, in JCasC:

```yaml
security:
  jwtBearer:
    issuers:
      - jwksUrl: "https://idp.example/realms/builds/protocol/openid-connect/certs"
        expectedIssuer: "https://idp.example/realms/builds"
        allowedAudience: "jenkins-api"
        requireBearerAccessToken: true
        protectedPaths: "/**/api/**,/job/**/buildWithParameters"
```

With this option enabled, the issuer and audience settings are required.
The token must contain a nonempty subject, a future expiration time and
`typ: Bearer` in the payload. A future `nbf` also prevents acceptance.
The JOSE header type is independent of the payload claim.

Each matching issuer checks its own claims and signature. If paths overlap,
any matching issuer can authenticate the request, so enable this option on
all issuers for paths that should only accept these tokens.
If none accepts a supplied Bearer token and any matching issuer requires
one, Jenkins returns HTTP 401. Resources with OAuth metadata keep their
existing challenge. Requests without a Bearer header still use the normal
Jenkins authentication flow.

### Upgrade note for overlapping issuer paths

Earlier versions could authenticate a POST using the signature from one
matching issuer and the claims accepted by another. This no longer works,
even if both new settings are unset. Check that a single matching issuer
accepts both the signature and the claims for each token you use.

The HTTP authentication scheme is case-insensitive. If a Bearer token is
ignored and Jenkins falls back to an existing session, the usual CSRF
crumb requirement still applies to POST requests.

## Groups from the security realm

Some identity providers cannot put the groups of the user in the token. For example, Google ID tokens have no groups claim.
When Jenkins uses a security realm that records the groups at each login (such as the SAML plugin with Google), set `groupsFromSecurityRealm` on the issuer.
The token then only proves the identity of the user, and Jenkins gets the groups of the user in the same way as for an API token:

- The plugin ignores the groups claim of the token.
- The plugin does not create users. If Jenkins does not know the user, the plugin ignores the token.
- With a security realm that cannot look up users (such as SAML), the groups are the ones that Jenkins recorded at the last login of the user. A user that never logged in to Jenkins has no groups.

For example, to accept Google ID tokens issued to one OAuth client, with the groups from the SAML login:

```yaml
security:
  jwtBearer:
    issuers:
      - jwksUrl: "https://www.googleapis.com/oauth2/v3/certs"
        allowedAudience: "<OAuth client ID>.apps.googleusercontent.com"
        protectedPaths: "/jenkins/**/api/**"
        usernameClaim: "email"
        groupsFromSecurityRealm: true
```

The protected paths are matched against the full request path, so they include the context path of Jenkins (`/jenkins` in this example).

For manual tests you can use following commands to request a token and use it to access the API:

```bash
export IDP_URL="...."
export CLIENT_ID="jenkins-local" # Assuming it matches your audience (public client, not recommended)
export HTTP_AUTH="Authorization: Bearer $(step oauth --client-id ${CLIENT_ID} --provider $IDP_URL --scope="roles offline_access profile openid email" | jq -r .access_token)"
http -v ":8080/jenkins/api/json?tree=jobs[name]" "${HTTP_AUTH}"
```

## LICENSE

Licensed under MIT, see [LICENSE](LICENSE.md)
