# Contributing

Thanks for your interest. Issues and pull requests are welcome.

1. Open an issue first for anything larger than a small fix, so we can agree on the approach.
2. Build with the .NET 10 SDK and run both suites before opening a pull request: `dotnet test` and, in `python-engine`, `pytest`.
3. Keep the safety rules intact: private address space only, no payload capture, no plaintext secrets, and findings must show their evidence and confidence.
4. Add or update tests with the change, and a line in `CHANGELOG.md`.
5. Dependencies: check the licence before adding one and record it in `THIRD_PARTY_NOTICES.md`. Do not add GPL libraries to the shipped engine.
