# Copilot Instructions

Spring Boot 4 (Java 25) demo of layered API security: JWT authentication with rotating refresh tokens, OAuth2 user mapping, and three authorization styles (RBAC, ABAC, OPA/Rego). Persistence is in-memory H2 via JPA.

## Build, run, test

Use the Maven wrapper:

```bash
./mvnw clean verify                                   # build + all tests
./mvnw test -Dtest=SecurityDemoApplicationTests       # single test class
./mvnw test -Dtest=SecurityDemoApplicationTests#contextLoads   # single method
./mvnw spring-boot:run -Dspring-boot.run.profiles=dev # run locally
docker compose up -d                                  # OPA on :8181, loads src/main/resources/opa/authz.rego
```

- `app.security.jwt-secret` resolves from `${JWT_SECRET}` with **no fallback** in `application.yaml`. Anything that starts the Spring context (including `@SpringBootTest`) needs either `JWT_SECRET` set or the `dev` profile active (`application-dev.yaml` supplies a dev secret and enables the H2 console).
- OPA is optional at runtime; see the fail-open/closed note below.
- Formatting follows palantir-java-format (configured in `.idea`); there is no Maven lint/format plugin.

## Architecture

Packages under `com.bbyoda.security` are split by security concern, not by layer:

- `authentication/jwt` – `JwtService` issues HS-signed access tokens (subject = email, claims `userId`, `role`) and SHA-256 hashes refresh tokens. `JwtAuthFilter` runs before `UsernamePasswordAuthenticationFilter`, reloads the `User` via `UserDetailsService`, and puts the **`User` entity itself** as the principal.
- `authentication/local` – `/api/v1/auth/**` (register, login, refresh, logout, logout-all). Refresh tokens are random values stored **only as hashes** in `RefreshToken`; the raw value lives in an HttpOnly/Secure/SameSite=Strict cookie scoped to path `/api/v1/auth`. Refresh rotates (deletes the old hash, issues a new one); presenting a revoked/expired token revokes all of that user's tokens (replay defense).
- `authentication/oauth2` – `CustomOAuth2UserService` + `OAuth2UserInfoFactory` map Google/GitHub attributes into `User` (`AuthProvider`, `providerId`). Add a provider by implementing `OAuth2UserInfo` and registering it in the factory. Note: `oauth2Login` is not yet wired into `SecurityConfig`.
- `authorization/rbac` – `Role` enum owns a `Set<Permission>`; `Role.getAuthorities()` emits both `ROLE_<NAME>` and permission strings like `admin:read`. Use `hasRole(...)` for roles and `hasAuthority('x:y')` for permissions.
- `authorization/abac` – `AbacPolicy` enum holds predicate policies over an `AttributeContext` (subject, resource owner/type/department, action, time). `AbacService` (bean name `abacService`) evaluates/composes them (`allOf`/`anyOf`). `ResourcePermissionEvaluator` backs SpEL `hasPermission(id, 'Type', 'action')` and switches on type strings `Document`, `Report`, `AdminResource`; unknown types fail closed. It is registered via `MethodSecurityConfig`.
- `authorization/opa` – `OpaClient` (bean name `opaClient`) POSTs `OpaRequest` (built from `AttributeContext`) to `app.opa.url` + `app.opa.policy-path` (default `/v1/data/security/authz/allow`). `OpaAuthorizationManager` is a URL-level `AuthorizationManager` that derives resource type/id from the path. The Rego package `security.authz` in `src/main/resources/opa/authz.rego` must stay in sync with the input shape produced by `OpaRequest`.
- `config` – `SecurityConfig` (stateless, CSRF off, CORS for localhost:3000/4200/5173 with credentials, `PUBLIC_ENDPOINTS` list, URL rules for `/api/v1/admin/**` and `/api/v1/users/**`). `ApplicationConfig` defines `UserDetailsService` (lookup by email), BCrypt encoder (`app.security.bcrypt-strength`, default 12), and the `opaRestClient`.
- `common/resource/DemoController` – the showcase of every authorization style; its class Javadoc is the endpoint/test matrix. Documents are an in-memory map, not JPA.
- `common/exception/GlobalExceptionHandler` – all errors are returned as RFC 7807 `ProblemDetail`.

## Conventions

- Inject the authenticated user with `@AuthenticationPrincipal User user`; SpEL references it as `authentication.principal`. `User` implements `UserDetails` and `getUsername()` returns the email.
- Method-level authorization via `@PreAuthorize` using bean references by explicit name, e.g. `@abacService.isSameDepartment(authentication.principal, #dept)` or `@opaClient.isAllowed(authentication.principal, #ownerId, 'Document', 'read')`. Keep the `@Service("...")` names stable.
- Authorization code should fail closed (default deny). Exception: `OpaClient` returns `!app.opa.fail-closed-on-error` when OPA is unreachable, and that property defaults to `false` (i.e. fail-open) — be deliberate when touching it.
- New public endpoints must be added to `SecurityConfig.PUBLIC_ENDPOINTS`; everything else requires authentication.
- Request/response DTOs are grouped as nested static classes in `common/dto/AuthDtos` and validated with `@Valid` + Jakarta constraints.
- Lombok throughout: `@RequiredArgsConstructor` constructor injection with `private final` fields, `@Builder` for entities/DTOs, `@Slf4j` for logging. Authorization decisions are logged as `ALLOW`/`DENY`.
- Configuration lives under the `app.security.*` and `app.opa.*` prefixes, read via `@Value` with defaults where safe.
- Source comments use `// ── Section ───` banners and refer to "Phase 1–4" (auth → RBAC → ABAC → OPA) of the demo.
