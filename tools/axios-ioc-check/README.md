# axios-ioc-check

`axios-ioc-check` is a read-only scanner for the Axios npm supply-chain compromise disclosed on March 31, 2026.

It looks for known published indicators of compromise across:

- repository manifests and lockfiles
- common npm, yarn, and pnpm cache locations
- host artifacts, running processes, and Windows persistence

The scanner does not prove a machine is clean. It answers whether the currently published IOC set is present.

## Verdicts

The final verdict is one of:

- `compromised`
- `suspicious`
- `no_known_iocs`
- `inconclusive`

Interpretation:

- `compromised`: direct host evidence was found
- `suspicious`: malicious package versions were found in repo or cache data
- `no_known_iocs`: no published IOC matched
- `inconclusive`: a critical part of the scan could not be trusted

## Requirements

- .NET 10
- Linux, macOS, or Windows
- no external runtime dependencies

## Usage

From the repository root:

```bash
dotnet run --file tools/axios-ioc-check/axios-ioc-check.cs -- scan
```

The `scan` command is the default command, so these are equivalent:

```bash
dotnet run --file tools/axios-ioc-check/axios-ioc-check.cs -- scan
dotnet run --file tools/axios-ioc-check/axios-ioc-check.cs --
```

Common examples:

```bash
dotnet run --file tools/axios-ioc-check/axios-ioc-check.cs -- --help
dotnet run --file tools/axios-ioc-check/axios-ioc-check.cs -- --root /path/to/repo
dotnet run --file tools/axios-ioc-check/axios-ioc-check.cs -- --scope repo
dotnet run --file tools/axios-ioc-check/axios-ioc-check.cs -- --scope cache --format json
dotnet run --file tools/axios-ioc-check/axios-ioc-check.cs -- --scope repo,cache --report /tmp/axios-ioc-report.json
```

Options:

- `--root <path>`: root directory to inspect; defaults to the current working directory
- `--scope <csv>`: comma-separated scopes from `repo`, `cache`, `host`; defaults to `repo,cache,host`
- `--format <text|json>`: output format; defaults to `text`
- `--report <path>`: write the JSON payload atomically to disk
- `--help`: show help

Progress behavior:

- text mode writes a live single-line status only on interactive terminals
- json mode writes the JSON payload to `stdout` and progress to `stderr`
- redirected text output stays quiet until the final result

Exit codes:

- `0`: `no_known_iocs`
- `1`: `suspicious` or `compromised`
- `2`: `inconclusive` or command/report failure

## Scan Coverage

### Repository

The repo scope inspects:

- `package.json`
- `package-lock.json`
- `npm-shrinkwrap.json`
- `pnpm-lock.yaml`
- `yarn.lock`
- `node_modules/**/package.json`
- `node_modules/plain-crypto-js/setup.js`

Tracked malicious package versions:

- `axios@1.14.1`
- `axios@0.30.4`
- `plain-crypto-js@4.2.1`
- `@shadanai/openclaw@2026.3.31-2`
- `@shadanai/openclaw@2026.3.31-1`
- `@shadanai/openclaw@2026.3.28-3`
- `@shadanai/openclaw@2026.3.28-2`
- `@qqbrowser/openclaw-qbot@0.0.130`

### Cache

The cache scope checks common package cache roots when present, including environment-variable overrides and standard user cache locations.

It considers:

- `NPM_CONFIG_CACHE`
- `YARN_CACHE_FOLDER`
- `PNPM_HOME`
- `~/.npm`
- `~/.cache/yarn`
- `~/.cache/pnpm`
- `~/Library/Caches/Yarn`
- `~/Library/Caches/pnpm`
- `%LocalAppData%\npm-cache`
- `%LocalAppData%\Yarn\Cache`
- `%LocalAppData%\pnpm-cache`

### Host

Host inspection is best-effort and platform-specific.

Linux:

- `/tmp/ld.py`
- `/tmp/6202033`
- `/tmp/.{6}` hidden artifact heuristic
- temp staging artifacts
- running process command lines containing published IOC strings

macOS:

- `/Library/Caches/com.apple.act.mond`
- `/tmp/6202033`
- temp staging artifacts
- running process command lines containing published IOC strings

Windows:

- `%PROGRAMDATA%\wt.exe`
- `%PROGRAMDATA%\system.bat`
- `%TEMP%\6202033.vbs`
- `%TEMP%\6202033.ps1`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MicrosoftUpdate`
- running process command lines containing published IOC strings

For matching payload files, the scanner computes SHA-256 when a published file hash exists.

## JSON Contract

`--format json` emits a stable JSON payload with these top-level fields:

- `tool`
- `schemaVersion`
- `root`
- `scope`
- `verdict`
- `startedAtUtc`
- `durationMs`
- `summary`
- `stats`
- `findings`
- `skipped`

`stats` contains:

- `directoriesVisited`
- `filesConsidered`
- `filesInspected`
- `cacheFilesScanned`
- `hostSurfacesScanned`

Each finding contains:

- `category`
- `severity`
- `source`
- `matchedIndicator`
- `details`
- `hash`

Each skipped surface contains:

- `surface`
- `reason`
- `critical`

## Notes

- the scanner is IOC-based, not behavioral
- `no_known_iocs` is not proof of a clean machine
- host process inspection can be limited by OS permissions
- symlinks and reparse points are not traversed
- Linux whole-filesystem repo scans intentionally prune major system directories
