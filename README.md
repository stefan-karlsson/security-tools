# Security Tools

Small, standalone security utilities for local investigation and validation.

Each tool lives in its own folder under [`tools/`](tools/) and is designed to be runnable directly with the .NET 10 file-based app support.

## Repository Layout

```text
security-tools/
├── README.md
└── tools/
    └── <tool-name>/
        ├── README.md
        └── <tool-name>.cs
```

## Running Tools

From the repository root:

```bash
dotnet run --file tools/<tool-name>/<tool-name>.cs -- --help
```

Examples:

```bash
dotnet run --file tools/axios-ioc-check/axios-ioc-check.cs -- scan --root /path/to/repo
dotnet run --file tools/axios-ioc-check/axios-ioc-check.cs -- scan --host-only --json
dotnet run --file tools/axios-ioc-check/axios-ioc-check.cs -- self-test
```

## Available Tools

### `axios-ioc-check`

Path: [`tools/axios-ioc-check/`](tools/axios-ioc-check/)

Purpose:
Detect indicators of compromise related to the March 31, 2026 Axios npm supply-chain compromise.

Run:

```bash
dotnet run --file tools/axios-ioc-check/axios-ioc-check.cs -- scan --root /path/to/repo
```

Documentation:
[`tools/axios-ioc-check/README.md`](tools/axios-ioc-check/README.md)
