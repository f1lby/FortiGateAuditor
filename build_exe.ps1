# Builds FortiGateAuditor.exe (single file, no console window) from the scripts in this folder.
# Needs Python 3.9+ with tkinter, and PyInstaller (python -m pip install pyinstaller).
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

python make_icon.py fortiaudit.ico
python -m PyInstaller --noconfirm --clean --onefile --windowed `
    --name FortiGateAuditor `
    --icon fortiaudit.ico `
    --add-data "fortiaudit.ico;." `
    fortigate_audit_gui.py

Write-Host "Built: $PSScriptRoot\dist\FortiGateAuditor.exe"
