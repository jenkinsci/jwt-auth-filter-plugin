# JWT Auth Filter for Jenkins

The plugin authenticates signed OAuth access tokens on configured HTTP routes. Jenkins still makes
permission decisions through its authorization strategy. With no issuer policies configured, the plugin
does not authenticate requests. It does not replace the Jenkins security realm.

## First installation

1. Build and test the plugin on an isolated controller. Keep an administrative login outside the
   configured paths. Use HTTPS for Jenkins and for the issuer's public key set.
2. Choose an audience dedicated to Jenkins. Identify the signed claim whose value exactly matches
   the existing Jenkins user ID. Only the issuer's identity administrators should be able to change
   that value. Check direct user permissions and any grants to `authenticated`.
3. Under **Manage Jenkins → Security → JWT Bearer Token Authentication**, add one issuer policy
   per combination of paths, methods and required scopes. Include the Jenkins context path.
4. Start with read access. Verify the effective user, granted groups, denials and audit records before
   adding any write operation.

### Configuration as Code

This example assumes Jenkins is mounted at `/jenkins`. It permits bearer authentication for a single
job's JSON endpoint. Replace the example values with the exact issuer, key URL, resource audience,
scopes, identity claim and permitted groups for your deployment.

```yaml
security:
  jwtBearer:
    issuers:
      - expectedIssuer: "https://identity.example.org"
        jwksUrl: "https://identity.example.org/keys"
        allowedAudience: "https://ci.example.org/jenkins"
        signingAlgorithm: "RS256"
        protectedPaths: "/jenkins/job/example/api/json"
        allowedMethods: "GET"
        requiredScopes: "jobs.read"
        usernameClaim: "sub"
        groupsClaim: "groups"
        allowedGroups: "ci-readers"
        groupsFromSecurityRealm: false
        requireBearer: false
```

Use a separate, narrow policy for each write operation. For example, a policy for an approved build
could select `POST` on `/jenkins/job/example/build` and require `jobs.build`. Jenkins still checks the
user's permission to build that job. The plugin cannot distinguish operations embedded in the body
of one endpoint or restrict individual build parameter values. Such endpoints must enforce their
own operation and parameter permissions.

## Policy reference

| Setting | Enforcement |
| --- | --- |
| `expectedIssuer`, `allowedAudience` | Both required. The issuer must match `iss` exactly and the configured audience must be a member of `aud`. |
| `jwksUrl` | HTTPS URL without embedded credentials or a fragment. Restrict controller egress to approved key hosts. |
| `signingAlgorithm` | One pinned algorithm per policy. Defaults to RS256. Supports RS, PS and ES with 256, 384 or 512 suffixes. |
| `accessTokenMarker` | By default, the signed header type must be `at+jwt` or `application/at+jwt`. For a generic `JWT` header, configure a signed claim unique to access tokens, such as `token_use=access`. Confirm other token types cannot carry that marker. |
| `protectedPaths` | Comma-separated absolute paths or Ant patterns matched against the request URI without the query string. |
| `allowedMethods` | Defaults to GET. Comma-separated uppercase GET, HEAD, POST, PUT, PATCH or DELETE. |
| `requiredScopes`, `scopeClaim` | Require all space-separated scopes in the configured claim, which defaults to `scope`. Accepts a space-separated string or an array of strings. Blank required scopes prevent authentication. |
| `usernameClaim` | Defaults to `sub`. Require a stable string matching an existing Jenkins ID exactly. The plugin does not provision users or change names or email addresses. |
| `groupsFromSecurityRealm` | Defaults to false. Set true only for a realm that supports live account and group lookup. Lookup failure denies access in this mode. |
| `groupsClaim`, `allowedGroups` | Claim mode accepts a group string or a list of strings, default claim `groups`. Both modes restrict groups to the comma-separated allowlist. Empty means no group authorities. |
| `requireBearer` | Defaults to false. Set true to require bearer credentials on every request matching these paths, including other HTTP methods. Avoid broad patterns that include browser administration or login. |

A bearer token must match exactly one policy by path, method, issuer and audience. Ambiguous
matches fail. The filter requires a signed subject, an issued-at time and an expiration. It allows up
to 60 seconds of future clock skew for issuance, honors the not-before time and rejects tokens at
expiration. The issuer controls the lifetime. Use short-lived credentials and measure revocation
latency. There is no per-token introspection.

The key ID must select one public verification key with compatible algorithm and usage. The key set
is cached per policy for five minutes. Unknown IDs can trigger a refresh, limited to once every
30 seconds. Publish replacement keys before issuing tokens with them. Allow for the cache period
when removing keys. The controller rejects redirects and responses over 256 KiB and uses three-second
connection and read timeouts.

## Account and request behavior

The plugin checks account status whenever the realm can return it. A browser-only realm that explicitly
reports it cannot look up a user can use signed group claims for a known Jenkins account. In this mode,
the issuer must enforce account deactivation and current group membership. Neither mode substitutes
groups from a previous login. Every accepted identity has the Jenkins `authenticated` authority.

On a configured path, an invalid bearer credential terminates the request with HTTP 401. Missing
required scopes produce HTTP 403. Without a bearer credential, normal Jenkins authentication and
CSRF protection continue unless the route requires a bearer or an anonymous request needs a discovery
challenge. A verified bearer POST runs under the same request-scoped identity used for the crumb
decision. Browser sessions keep their original security context.

Optional `protectedResources` entries publish [OAuth protected resource metadata](https://www.rfc-editor.org/rfc/rfc9728.html)
at `/.well-known/oauth-protected-resource/<path>` under the Jenkins root. Their exact paths omit the
context path. Anonymous requests receive a bearer challenge. The `scopesSupported` list describes
available scopes. Configure enforcement separately with `requiredScopes` on each issuer policy.

## Audit and verification

The filter logs an internally generated request ID, method, path, verified issuer, client
(`client_id` or `azp`), immediate actor (`act.sub`), mapped user, outcome and HTTP status. Missing or
unverified identity fields use a dash. A downstream exception has status zero because Jenkins handles it
after the filter exits. Correlate the response header `X-Jenkins-JWT-Request-Id` with the final access log.
Keep these logs protected and avoid secrets in paths. The plugin never needs a raw token in a log.
Both group modes notify Jenkins security listeners on successful authentication.

Run `mvn -B -ntp clean verify` with a Jenkins-compatible JDK and Docker. Check the test reports under
`target/surefire-reports` because the Keycloak suite skips when Docker is unavailable. Before deployment,
record the HPI checksum and dependency versions. Verify allowed and denied requests, account removal,
group changes, key rotation, browser CSRF protection and audit delivery using the target controller's
authorization strategy. To disable bearer authentication, remove the issuer policies and optional
resource metadata through the same configuration mechanism used to install them.

## License

[MIT](LICENSE.md)
