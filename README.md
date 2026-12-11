# Splunk Lab Observer

A private, local web interface for seeing what is happening across a Splunk lab and working with an AI while retaining direct access to the evidence.

The agreed product direction is recorded in [the product brief](docs/PRODUCT_BRIEF.md). The first milestone covers Hindsight, Federation Pulse HQ, and Federation Pulse Spoke.

## Prepare the lab

The observer reads the lab through a loopback-only router and a read-only Splunk account. Both are set up from the lab checkout (`~/splunk-lab/lab/observer.sh`):

```sh
./observer.sh web       # each Splunk Web serves under /lab/<container>/ (restarts the lab once)
./observer.sh router    # p-observer-router on 127.0.0.1:8190: /lab/<c>/ -> Splunk Web, /mgmt/<c>/ -> splunkd
./observer.sh account   # read-only lab_observer user on every instance
./observer.sh status    # every Splunk Web and lab_observer login through the router
```

The account's password is written only to `~/.config/splunk-lab-observer/splunk.json` (mode 600). Splunk Web keeps answering on its old address: `/` redirects to `/lab/<container>/`.

## Run the observer

From this checkout:

```sh
python3 -m observer.server
```

To use Ask Claude, run the observer with the Anthropic SDK installed, for example in a virtual environment (Debian's Python has no `ensurepip`, so bootstrap pip with `get-pip.py` if `python3 -m venv` leaves none):

```sh
python3 -m venv .venv && .venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m observer.server
```

Then open the panel and paste an Anthropic API key. It is saved in `~/.config/splunk-lab-observer/anthropic.json` (mode 600) and never shown again; `ANTHROPIC_API_KEY` works too.

Open <http://127.0.0.1:8765/observer/>.

- **Wall:** choose components, switch each between a live Splunk screen and a timestamped preview, arrange them by dragging or with the arrows, focus one, and save the layout. Live screens are full Splunk pages; sign in with your own lab account, or use "Sign in live views" to sign every live view in as the test account. Focusing a live view keeps its page: the same frame is enlarged, with its current path, back and reload above it. A live view reopens on the screen it last showed, and the focused view is kept in the address so a reload or bookmark returns to it. Headless components (forwarders, load balancer, generators) show their container log and resource use. The wall is grouped by site, each tile's edge shows its condition, and a status bar above the tabs counts conditions, the lab host's disk wait and load, cluster health, signed-out views and a live Claude session. A Splunk health feature that most instances report at once (on one host, usually I/O wait on the shared disk) is shown once above the wall, with Splunk's reason and the host's measured disk wait, and those tiles get a grey edge instead of yellow. A strip of cluster cards shows each cluster's manager or captain, members running, replication and search factor, maintenance mode, rolling restarts and any app whose version or build differs between members. A live view whose Splunk session has ended (a restart, an expired session) or whose changes Splunk refuses (a stale CSRF token) says so on its tile, with a button to sign it in again; the observer reads this from Splunk Web's own answers as they pass through. An instance where the read-only account is missing shows "no observer account"; `./observer.sh account` in the lab checkout creates it. Live views scrolled out of sight for three minutes, or in a background browser tab for ten, pause to their preview and resume when seen again. The theme follows the system, or choose light or dark with the button in the header.
- **Overview:** discovered components, clusters, and relationships. Every fact shows its source and check time. Your own names and descriptions are marked as labels and never replace discovered facts.
- **Coverage:** each app's screens, panels, page sections, actions, saved searches, commands, REST handlers, inputs and KV collections, read from the app's source at the ref matching the installed version and build, against six cases (normal, empty, incorrect, permission, error, recovery). The installed version on each component is shown next to the source version. Pass and fail link to the run and steps that show them. List app sources in `~/.config/splunk-lab-observer/coverage-sources.json` (see `observer/coverage.py`).
- **Changes:** state changes found by the minute-by-minute background checks, each linked to the observation that showed it.

- **Ask Claude:** a panel beside the wall where you ask about the lab or ask for something to be done. Claude investigates with read-only tools (lab registry, recorded history, splunkd REST and aggregate searches as `lab_observer`, container logs), opens the screens it is looking at in your focused view, and asks before any change. Each step shows the evidence sent to Claude. Container start, stop and restart, and Splunk changes through splunkd REST as `lab_operator` (when the lab's `./observer.sh operator` has created that account), each wait for your approval of the stated reason, effect and cleanup. For an app workflow Claude proposes a walkthrough; once you start it, Claude reads and clicks in your live view (each element is highlighted), and waits for Continue after every step. Pause or Take over holds its next action until you hand back. A Claude Code session on the lab PC asks the same way (`python -m observer.terminal approve ...`), and requests are kept in the store, so one made before the observer restarted can still be answered; a request whose run was cut off by the restart is closed as expired. Each run keeps a record: the lab's versions and state when it started, every step, screenshots, failures, and Claude's verdict for a test, downloadable as JSON. Runs and their screenshots are kept for 30 days unless you pin them. Pick an earlier run to continue it.

- **Checks:** comparisons between what an app shows and an independent reading of the same fact (Splunk's own index list, server GUID, member list, installed versions). The observer runs them as the read-only account, without an AI model, only when you start them: one check or all of them from the Checks tab. Nothing runs on a schedule. Each result is pass, fail or unverified, links to the readings it rests on, and marks the matching coverage case. A reading that cannot be taken is unverified, never passed. A check can also read a page: a headless browser signed in as the read-only account opens the page with the given filters, waits until its searches have settled, and takes the values it shows, so a dashboard that renders a wrong number fails even when the search behind it is right (Hindsight's Overview status cards are checked this way against a separate count, for thirteen filter combinations). Open this page on such a check shows the same page in your own view. If a check fails for a reason you know and accept, Accept as known records your reason; the check still shows its finding and its coverage mark stays failed, but it no longer counts as a failed round or a new failure. The acceptance ends by itself when the check passes or fails with a different finding. Checks ship in `observer/checks/*.json`; add your own in `~/.config/splunk-lab-observer/checks.json` (format in `observer/checks.py`). The read account must be able to see each app's saved searches and lookups: each app ships a read-only role for this (Federation Pulse's auditor roles, Hindsight's `hindsight_viewer`), and `./observer.sh app-roles` in the lab checkout adds them to `lab_observer`.
- **Fixture runs:** some features can only be checked with data the lab does not hold. `python -m observer.fixture_hindsight --approved-by-owner` adds one asset-context row and one exception to Hindsight through the app's own handler as `lab_operator`, reads what the app then shows as the read-only account (normal, empty, bad input, no permission, recovery), and removes both again, whatever happens. It changes the lab, so it runs only with the owner's agreement, and it is kept as a run with coverage marks.
- **Claude Code from the terminal:** when Claude Code works on the lab from a terminal conversation on the lab PC, it records its steps with `python -m observer.terminal` (`start`, `show <component> [path]`, `note`, `did`, `coverage`, `end`). With `signin`, `read`, `click`, `type`, `select` and `upload` it works in your focused view as the test account, so you watch the same session; these fail when no observer page is open. `upload` takes a package from `~/.local/share/splunk-lab-observer/packages/`. An open observer page follows the live session: the panel opens, each step appears, and each screen it shows opens in your focused view. Terminal sessions are marked ⌨ in the conversation list.

Background work: discovery every 5 minutes, health (container state, Splunk health, splunkd messages, web reachability, resource use) every minute, the lab host's CPU, disk wait and memory every minute, and previews of the Splunk Webs every hour. A scheduled preview round skips an instance whose recorded state has not changed since its last preview (for up to three hours); "Capture previews" takes all of them. Previews are taken at half scale by a headless browser container signed in as `lab_observer`, and the search jobs each page load starts are deleted afterwards; the first run builds `localhost/lab-observer-capture`. The open page is told about changes over one server-sent event stream (`/observer/api/events`) and asks every 20 seconds only when that stream is down; its script and stylesheet are cached by the browser until they change. Observations are kept for 30 days and previews for 48 hours, under `~/.local/share/splunk-lab-observer/`. Use `--no-capture` to skip previews.

## Open it from a Mac on the same LAN

On the mini PC, create a certificate for its current private IP address and an owner password. The files are created under `~/.config/splunk-lab-observer/`, outside this repository:

```sh
python3 -m observer.setup_lan --address 192.168.3.86
python3 -m observer.server --lan-address 192.168.3.86
```

The setup command prints the certificate's SHA-256 fingerprint and the path to a one-time password file. Read that file on the mini PC, save the password on your Mac, then remove the one-time file. Copy `cert.pem` to the Mac and trust it in Keychain Access only after its fingerprint matches the mini PC's output. The certificate is valid for this IP address for one year; renew it and update trust if the IP changes or the certificate expires.

On the Mac, open **https://192.168.3.86:8765/observer/** and sign in with the observer password. Splunk then presents its own normal login inside the view. The observer listens only on the named private IP and port; this setup does not add router port forwarding. The LAN listener uses Python's small HTTP server behind TLS and is intended for this trusted home network.

Trusting the certificate matters for speed as well as for the warning: a browser that does not trust it keeps no cache, and every Splunk page then downloads all of its files again. The wall shows a notice when it sees that happening.

## Start it with the workstation

```sh
.venv/bin/python -m observer.service install --lan-address 192.168.3.86 --port 8766
sudo loginctl enable-linger "$USER"   # once, so it starts at boot and not only when you sign in
```

This writes a systemd user service for this checkout (`journalctl --user -u splunk-lab-observer.service` for its log). `python -m observer.service remove` takes it out again. The lab itself, its router and the forwarders are started from the lab checkout (`./lab.sh start`, `./observer.sh router`).

Ask Claude uses `claude-opus-5-5`; set `OBSERVER_CLAUDE_MODEL` in the observer's environment to use another model id.

Run the tests with:

```sh
.venv/bin/python -m unittest discover -s tests
```

The tests of the page itself (`tests/test_page.py`) drive it in the preview-capture browser image and are skipped where podman or that image is missing. The assistant's tests are skipped without the `anthropic` package.
