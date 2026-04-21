# PCredz Studio

PCredz Studio is a Windows desktop analyst workspace for credential extraction and network-authentication triage from PCAP files, PCAP directories, and optional live capture sources.

- GitHub: [github.com/Ayman-Elbanhawy/PCredzStudio](https://github.com/Ayman-Elbanhawy/PCredzStudio)
- Website: [SoftwareMile.com](https://softwaremile.com)
- Support: [Github@Softwaremile.com](mailto:Github@Softwaremile.com)

## GUI Preview

### Main Dashboard

![PCredz Studio main dashboard](docs/help/assets/main-dashboard.png)

### Credentials Workspace

![PCredz Studio credentials tab](docs/help/assets/credentials-tab.png)

## What It Does

- Open and analyze a single `PCAP` or `PCAPNG` file
- Recursively analyze directories that contain multiple capture files
- Enumerate capture interfaces on Windows through Scapy/Npcap
- Start and stop live capture for analyst-driven triage
- Extract credentials and authentication artifacts from supported plaintext and hash-bearing protocols
- Export findings and full credential evidence to CSV, JSON, and HTML
- Store analyst sessions, findings, credentials, and notes in a local SQLite database

## Desktop Workflow

1. Start the app with `StartMe.bat`.
2. Pick a live interface, or open a PCAP file or folder.
3. Optionally exclude hosts or disable protocol families before analysis.
4. Review KPI cards, charts, findings, credentials, and activity tables.
5. Export findings or sensitive credential evidence as needed.
6. Save notes in the built-in notes tab for case tracking.

## Windows Startup

### Recommended

Run `StartMe.bat` from the repo root:

```bat
StartMe.bat
```

The launcher:

- creates `.venv` if needed
- installs Python dependencies from `requirements-studio.txt`
- compiles the `pcredz_studio` package
- checks for Npcap for optional live capture
- downloads the current Npcap installer to `.downloads` if it is not detected
- launches the desktop GUI

### Optional Dependencies

- **Python 3.11+** is required to run the desktop application
- **Npcap** is optional for file and folder analysis, but required for live capture on Windows

`StartMe.bat` uses these generic variables internally:

- `APP_NAME`
- `APP_ROOT`
- `APP_SOURCE`
- `APP_VENV`
- `NPCAP_INSTALLER`
- `NPCAP_URL`

If Npcap is missing, the launcher downloads the installer and opens it so live capture can be enabled. File-based PCAP analysis still works even if Npcap is not installed.

## Manual Launch

```powershell
py -3.11 -m venv .venv
.venv\Scripts\python -m pip install --upgrade pip setuptools wheel
.venv\Scripts\python -m pip install -r requirements-studio.txt
.venv\Scripts\python -m pcredz_studio
```

## Repository Layout

- `pcredz_studio/main.py`: Main Qt desktop window and startup logic
- `pcredz_studio/analysis.py`: Packet inspection and extraction routines
- `pcredz_studio/workers.py`: Background file and live-capture workers
- `pcredz_studio/reports.py`: CSV, JSON, and HTML export helpers
- `docs/help/index.html`: Full public HTML help guide
- `StartMe.bat`: Windows dependency bootstrap and launcher

## Help

The repository includes a polished HTML help guide with setup steps, feature descriptions, screenshots, and export guidance:

- open `docs/help/index.html` directly, or
- use the **Open Help** button inside the application

## Notes On Live Capture

- Live capture depends on Scapy seeing a functional Windows capture stack
- On Windows, that generally means installing Npcap
- If the probe or live capture action fails, run the app as Administrator and verify Npcap is installed correctly

## License

This repository is distributed under the legal terms stored in the root `LICENSE` file. See [`LICENSE.md`](LICENSE.md) for the GitHub-facing repository notice.
