# CVE Investigator

CVE Investigator is an interactive Python console for exploring CVEs from the
[National Vulnerability Database (NVD)](https://nvd.nist.gov/) and CISA's
[Known Exploited Vulnerabilities (KEV) catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

It provides commands for inspecting individual CVEs, loading CVEs for a date
range, filtering records, generating CVSS/CWE statistics, checking KEV status,
and mapping CWEs to OWASP Top 10 groups.

## Requirements

- Python 3.10 or newer
- Internet access
- `requests`

Install the dependency from the repository root:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Command Prompt users can activate the virtual environment with:

```bat
.venv\Scripts\activate.bat
```

## Starting the application

Run the application from the repository root:

```powershell
python cve_investigator.py
```

The program loads its plugins, displays project information, and starts an
interactive prompt.

## NVD API key

An NVD API key is optional, but strongly recommended for larger searches.
Place the key in `NetworkServices/key.txt` as a single line of text:

```text
your-nvd-api-key
```

This file is ignored by Git. If the file is missing or unreadable, CVE
Investigator continues with the public NVD rate limit.

Without a key, NVD requests are slower by design and the application waits
between API calls. CISA KEV data can be retrieved without a key.

## Console commands

Use `help` to list commands and `help <command>` to display a plugin's help.

```text
help
help cve
exit
```

### Inspect project information

```text
info
```

### Inspect a CVE

Look up and print a short summary:

```text
cve CVE-2021-44228
```

Print the available fields of the parsed CVE:

```text
cve show CVE-2021-44228
```

Print one parsed field:

```text
cve descriptions CVE-2021-44228
cve references CVE-2021-44228
```

The general parameter form is:

```text
cve <field-name> <CVE-ID>
```

The CVE must use `CVE-YYYY-NNNNN`-style formatting. NVD lookups are cached for
the duration of the console session.

### Generate statistics

Statistics are based on a shared in-memory cache. Configure a date range,
optionally add filters, load the CVEs, and run a statistic.

```text
stats set_start 2024-01-01
stats set_end 2024-01-31
stats show_config
stats load_cache
stats filter
stats crunch_cvss_distribution
```

Available configuration commands:

| Command | Purpose |
| --- | --- |
| `stats set_start YYYY-MM-DD` | Set the start date |
| `stats set_end YYYY-MM-DD` | Set the end date |
| `stats add_keyword WORD` | Require a keyword in CVE descriptions |
| `stats remove_keyword WORD` | Remove a required keyword |
| `stats add_omitted_keyword WORD` | Exclude CVEs containing a keyword |
| `stats remove_omitted_keyword WORD` | Remove an omitted keyword |
| `stats add_cwe CWE-NNN` | Limit results to one CWE |
| `stats remove_cwe CWE-NNN` | Remove a CWE filter |
| `stats omit_cve_status STATUS` | Exclude a CVE status |
| `stats include_cve_status STATUS` | Stop excluding a CVE status |
| `stats show_config` | Show configuration and cache size |
| `stats load_cache` | Load matching date-range CVEs from NVD |
| `stats clear_cache` | Clear loaded CVEs |
| `stats reset` | Reset all statistics configuration |
| `stats filter` | Apply filters to the loaded cache |

Valid CVE statuses include `Received`, `Awaiting Analysis`,
`Undergoing Analysis`, `Analyzed`, `Modified`, `Deferred`, and `Rejected`.
The default configuration omits `Rejected` records.

Available analyses:

```text
stats crunch_cvss_distribution
stats crunch_attack_vector
stats crunch_cwe_top_10
stats crunch_cvss_version_representation
stats crunch_exploit_status
```

To compare a set of keyword filters stored in a text file, place one keyword
per line and run:

```text
stats file_based_comparison path\to\keywords.txt
```

Every crunch command automatically applies the current filters. Filters apply
to publication date, included keywords, omitted keywords, CWE values, and CVE
status.

### Check CISA KEV status

Check whether one CVE is in CISA's catalog and compare publication and KEV
dates:

```text
cisakev CVE-2021-44228
```

Calculate time-to-exploitation metrics:

```text
cisakev time_to_exploitation
cisakev time_to_exploitation_from 2024-01-01
cisakev time_to_exploitation_cache
cisakev time_to_exploitation_cache_filtered
cisakev refresh_kev_cache
```

The KEV plugin downloads CISA's catalog in memory; it does not require an NVD
API key for the catalog itself.

### Map CVEs to OWASP Top 10

Check one CVE:

```text
owasp CVE-2021-44228
```

Summarize OWASP Top 10 matches in the filtered cache:

```text
owasp filtered_cache
```

The mapping uses CWE associations and OWASP Top 10 2021 definitions.

### Dump CVE summaries

Dump all currently cached CVEs to a timestamped text file:

```text
dumper dump
```

Dump only CVEs in the filtered cache:

```text
dumper dump filtered
```

The generated filename is based on the current date and time.

## Console context

The console supports a command context prefix and suffix:

```text
set_context stats
show_config
unset_context
```

With the example context above, `show_config` is expanded to
`stats show_config`. A two-value context can be set with:

```text
set_context stats cwe
```

`unset_context` removes the current prefix and suffix.

## Project structure

```text
cve_investigator.py                 Application entry point
NetworkServices/                    NVD, CISA, and generic HTTP API clients
Parsers/                            CVE, CWE, CPE, source, CVSS, and SSVC parsers
Parsers/CVSSMetricParsers/         CVSS v2, v3.0, v3.1, and v4.0 parsing
Parsers/SSVCMetricParsers/         SSVC v2.0.3 parsing
Tools/Console.py                    Interactive command loop
Tools/Plugins/BasePlugin.py         Plugin contract
Tools/Plugins/PluginManager.py      Plugin discovery and validation
Tools/Plugins/Plugins/             Built-in commands
Tools/configuration.py             Version and project metadata
Writers/FileWriter.py              File-writing helper
```

Plugins are loaded automatically from `Tools/Plugins/Plugins`. A plugin module
must contain a class with the same name as the module and implement the
`BasePlugin` contract:

- `validate_command(params)`
- `run(params)`
- plugin identity, description, type, and help text

Each plugin receives the same shared cache and filtered-cache objects. This
allows commands such as `stats`, `dumper`, `owasp`, and `cisakev` to reuse CVE
objects loaded during the session.

## Development checks

The parser tests use Python's standard test discovery:

```powershell
python -m unittest discover -s . -p "test_*.py"
```

Run the application with the local virtual environment rather than
system-wide Python to keep dependencies isolated.

## License

CVE Investigator is distributed under the GNU General Public License v3.0.
See [LICENSE](LICENSE) for the full text.
