# @regidi-id/cli

Release candidate. In your Git project, set APP_URL to the application origin. Run regidi init, compare the code in your browser and approve the requested changes. Run regidi doctor to check your registration. Keep .env.regidi.local private. Set REGIDI_PROVIDER=oidc for an isolated agent session alongside human login. [Integration guide](https://github.com/regidi-id/docs).

[Candidate archive and checksums](https://github.com/regidi-id/cli/releases/tag/v0.1.0-rc.3) · [Setup instructions](https://github.com/regidi-id/docs#quickstart)

The CLI configures the relying party and checks the registered callback. To make the application discoverable from its URL, publish the [application descriptor](https://github.com/regidi-id/docs#application-discovery) using the resulting issuer, client ID and callback. Temporary pairing is consumed by the CLI; applications do not parse an expiry field from it.
