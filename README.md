# Amazfit Device Tools

A desktop toolkit for Amazfit watches. Download firmware, create custom map tiles, manage workout records, and automate supported workflows from the command line.

## What you can do

- **Download watch firmware.** Look up firmware available for your selected watch and save the available full or differential packages to your computer. Availability depends on the watch and the firmware service.
- **Create your own map tiles.** Select a region and generate offline map tiles on your computer from OpenStreetMap data. Build terrain, elevation contours, or ski-map layers with the corresponding plugins, then transfer compatible tiles to your watch.
- **Manage and view workout records.** Browse your Zepp activity history, review routes and metrics, and compare workouts. Save activities to a local library for offline use, or export supported records as GPX, TCX, or FIT.
- **Automate with the CLI.** Use the command-line interface from scripts or AI agents. Supported commands provide structured JSON output, and long-running tasks can be queried or cancelled.

## Download and run

The current public desktop package is for **Windows 11 x64**. Open the [release page](https://github.com/StoneTang1981/Amazfit-device-tools-releases/releases) for the available packages and release notes. Download `Device_Tools-windows-amd64.zip`, extract it, and open `Device_Tools.exe`. macOS desktop packages are pending release.

To check the program version from PowerShell:

```powershell
.\Device_Tools.exe --version --json
```

The app verifies signed update metadata and downloads. Use the app to check for desktop and plugin updates.
