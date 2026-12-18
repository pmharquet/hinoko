# Security policy

## Supported versions

Only the latest release gets security fixes. The [Releases](https://github.com/pmharquet/hinoko/releases) page lists it. To move to it, see [Update](docs/production.md#update).

## Report a vulnerability

Never report a vulnerability in a public issue, pull request or discussion.

1. Open [Report a vulnerability](https://github.com/pmharquet/hinoko/security/advisories/new). Only the maintainers see the report.
2. Say which version and which part is affected: the hub, the agent, the web UI, an image, a compose file or the docs' instructions.
3. Give the steps to reproduce it, and what an attacker gets.

The answer comes in the report's thread. A fix ships in a new release, then the advisory is published with credit to you, unless you ask otherwise.

## Scope

In scope: the code of this repository, the release images on `ghcr.io/pmharquet/hinoko-*`, and what the docs tell operators to run.

Out of scope:

- Root commands run through the features made for them, such as the terminal and deployment commands. hinoko gives them to its accounts by design.
- A vulnerability of a third-party program hinoko runs, such as Caddy, Postgres, Trivy or WireGuard. Report it to its project. Tell us too when hinoko's way of running it makes it worse.
- Findings that need control of the hub's machine, its `.env` or its database.

## Check what you run

- [Verify the images](docs/production.md#verify-the-images) checks the signature and the SBOM of a release image.
- [Hub security](docs/production.md#hub-security) lists how the hub protects itself.
