<p align="center"><img src="docs/images/g11-lms-logo.svg" alt="" width="54" height="54"></p>
<h1 align="center">G11 LMS · Central Identity</h1>
<p align="center">A self-hosted learning platform from CO3103 Group 11</p>
<p align="center">
  <a href="https://github.com/henpham1412/co3103-g11-central-identity/actions/workflows/ci.yml"><img src="https://github.com/henpham1412/co3103-g11-central-identity/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI on main"></a>
  <img src="https://img.shields.io/badge/Java-25-374151" alt="Java 25">
  <a href="https://github.com/henpham1412/co3103-g11-lms-instance/releases/tag/v1.0.0"><img src="https://img.shields.io/badge/G11_LMS-v1.0.0-226962" alt="G11 LMS release v1.0.0"></a>
</p>

<p align="center">
  <a href="https://github.com/henpham1412/co3103-g11-central-identity">Central Identity</a> ·
  <a href="https://github.com/henpham1412/co3103-g11-lms-instance">LMS Instance</a> ·
  <a href="https://github.com/henpham1412/co3103-g11-frontend">Frontend</a>
</p>

Central Identity registers global user identities, authenticates registered LMS clients, signs access tokens and exposes the public verification keys. It owns profiles, account status, session-related security checks and password recovery. The LMS Instance owns local role, membership and learning permissions.

The accepted production deployment is [G11 LMS v1.0.0](https://github.com/henpham1412/co3103-g11-lms-instance/releases/tag/v1.0.0) at [g11lms.app](https://g11lms.app). It uses digest-pinned Linux/amd64 images. The owner controls HTTPS access for demonstrations.

## Service interface

| Function | Direct API |
| --- | --- |
| Register and sign in | `POST /api/v1/auth/register`, `POST /api/v1/auth/login` |
| Recover or reset a password | `POST /api/v1/auth/forgot-password`, `POST /api/v1/auth/reset-password` |
| Read and update the current profile | `GET /api/v1/users/me`, `PATCH /api/v1/users/me` |
| Publish verification keys | `GET /.well-known/jwks.json` |

The same-origin gateway adds the `/identity` prefix. Login validates the registered LMS client and its callback. The browser sends the signed JWT to LMS endpoints, where the LMS combines the identity with a local access record. [Project architecture](https://github.com/henpham1412/co3103-g11-lms-instance) · [LMS security contract](https://github.com/henpham1412/co3103-g11-lms-instance/blob/1d5e3c72ea50c94a0f98be170000735cfadce2e1/docs/security-contract.md)

## Develop or run locally

| Layer | Technology |
| --- | --- |
| Application | Java 25, Spring Boot 4.1.3, Spring Security, Spring Data JPA and Flyway |
| Toolchain | Maven 3.9.12 via Maven Wrapper |
| Database | PostgreSQL 18.6 for local development; separate PostgreSQL 18.7 service in the accepted production release |

Use the [shared Docker Quick Start](https://github.com/henpham1412/co3103-g11-lms-instance/blob/1d5e3c72ea50c94a0f98be170000735cfadce2e1/docs/deployment-and-demo-guide.md#3-fresh-local-deployment) for the complete stack. For a standalone local service, use the [developer and API guide](docs/identity-development.md) for environment configuration, JWT keys, CORS, recovery settings, Maven and database-backed test commands. Start configuration from [`.env.example`](.env.example) and store secrets privately.

## Verification and limits

[Exact-main Central Identity CI](https://github.com/henpham1412/co3103-g11-central-identity/actions/runs/47633236879) passed. The [production acceptance archive](https://github.com/henpham1412/co3103-g11-lms-instance/releases/download/v1.0.0/PRODUCTION_FINAL_ACCEPTANCE_20261208.zip) records the admitted artifact and verifies trusted HTTPS, valid same-origin registration and OAuth login, and rejection of an unrelated browser origin. Production SMTP delivery is outside those acceptance checks. The [LMS documentation hub](https://github.com/henpham1412/co3103-g11-lms-instance) holds the deployment and reproducibility instructions.
