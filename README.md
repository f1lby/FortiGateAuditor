# FortiGate Auditor

V1.0 by F1lby (https://github.com/f1lby/), released under CC0 1.0 Universal.
On start-up the app shows a splash screen with these details for 2 seconds. They also appear in the
window's title bar and in the header at the top of the app, where the GitHub link can be clicked.

Checks FortiGate (FortiOS) configuration backups for security weaknesses and explains how to fix each one.
Files are analysed locally; nothing is sent anywhere.

## Use the app

Run `dist\FortiGateAuditor.exe` (no install, no Python needed). It is a single file you can copy anywhere.

1. **Add files...** or **Add folder...** to pick `.conf` backups. You can also drag files onto the .exe icon.
2. **Run audit** (F5).
3. Click a finding. The Details panel shows:
   - **At a glance:** a short description, risk and remediation.
   - **On this device:** the device, location in the config and the evidence found.
   - **Description, Risk, Remediation:** detailed explanations, with CLI examples.
   - **More information:** clickable links to Fortinet documentation, community articles and PSIRT advisories.

   The coloured buttons toggle severities; the search box filters.
4. **Export report** (menu) saves the findings currently shown as:
   - **HTML**, **Word (.docx)** or **PDF**: an overview, a summary table per device (short description, risk
     and remediation), then a detailed section per finding with CLI examples and clickable Fortinet links.
   - **CSV** (opens in Excel), **JSON** or **text**: the same fields, for spreadsheets and other tools.

   **Copy finding** copies the full detail of one finding.

   PDFs are made by printing the report with Microsoft Edge (built into Windows) in the background; Chrome is
   used if Edge is missing. Word files are built directly, so Word is only needed to open them.

Shortcuts: Ctrl+O add files, F5 run, Ctrl+F search, Ctrl+E export (choose the type in the save dialog).

## Command line

`fortigate_audit.py` is the same engine without the window:

    python fortigate_audit.py backup.conf
    python fortigate_audit.py *.conf --format csv -o findings.csv --min-severity medium
    python fortigate_audit.py fw.conf --fail-on high      # exit code 1 if any high/critical
    python fortigate_audit.py fw.conf --brief             # short fields only, no detailed text or links
    python fortigate_audit.py *.conf -o audit.docx        # Word report (format taken from the extension)
    python fortigate_audit.py *.conf -o audit.pdf         # PDF report (needs Edge or Chrome)
    python fortigate_audit.py *.conf -f html -o audit     # HTML report; the extension is added

`--format` accepts text, json, csv, html, docx and pdf. If it is left out, the format follows the `-o` file
extension (text when printing to the screen).

## Files

| File | Purpose |
|---|---|
| `fortigate_audit.py` | Parser, checks, command line and text/CSV/JSON output |
| `fortigate_reports.py` | HTML, Word (.docx) and PDF reports (standard library only) |
| `fortigate_kb.py` | Knowledge base: short and detailed description, risk, remediation and Fortinet links for every check |
| `fortigate_audit_gui.py` | The Windows app (tkinter) |
| `make_icon.py`, `fortiaudit.ico` | Generates the app icon |
| `build_exe.ps1` | Rebuilds `dist\FortiGateAuditor.exe` |
| `samples\` | Two invented test configs (not real devices) |
| `tests\` | Smoke tests for the GUI and the built .exe; `kb_check.py` checks every check ID has complete text and links; `pdf_to_png.ps1` renders PDF pages for a visual check |

## Rebuild the .exe

Needs Python 3.9+ with tkinter, and PyInstaller (`python -m pip install pyinstaller`). Then:

    .\build_exe.ps1

## Limitations

- FortiOS omits default settings, so missing settings are assumed to be FortiOS 7.x defaults.
  Export with `show full-configuration` for the most accurate results.
- Internet-facing interfaces are recognised by `role wan`, names starting with "wan" and SD-WAN members.
- No policy shadowing analysis, address-group expansion or local-in policy checks.
- The .exe is unsigned, so Windows SmartScreen or endpoint protection may warn the first time it runs.
- Reference links were checked in December 2026. Fortinet reorganises its documentation from time to time,
  so re-check links before sending a report to a client. CLI examples are illustrative: adapt them to the
  device and test changes in a maintenance window.
