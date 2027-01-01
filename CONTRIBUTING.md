# Contributing to hl7hippo

Thank you for your interest in contributing to **hl7hippo**.

## Development Workflow

1. Fork the repository and create a topic branch off `main`.
2. Make focused, well-tested changes.
3. Run the local verification suite before opening a pull request:

```bash
cargo test --workspace && pytest
```

4. Bump the package version following [Semantic Versioning](https://semver.org/) and add a matching section to `CHANGELOG.md`. Every pull request targeting `main` is validated by the `Require Version Bump` CI check.
5. Open a pull request against `main` using the pull request template.

## Reporting Bugs and Requesting Features

- For bugs or feature requests, open an issue using the GitHub issue forms.
- For security vulnerabilities, **do not** open a public issue. Follow [SECURITY.md](./SECURITY.md) and email **contact@datahippo.ai**.

## License

By contributing to hl7hippo, you agree that your contributions will be licensed under the [Apache License, Version 2.0](./LICENSE).
