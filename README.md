# tshare

Secret-link file sharing and collaboration over [Tailscale Funnel](https://tailscale.com/kb/1311/tailscale-funnel). Single Go binary, stdlib only, macOS + Linux.

Default is the simplest thing possible: `tshare <path>` → one public, unguessable HTTPS link. Everything else is opt-in flags.

## Build

```sh
brew install go                                  # if needed
git clone https://github.com/logiota/TShare
cd TShare && go build                            # → ./tshare
sudo make install                                # optional: /usr/local/bin/tshare
```

Requires Tailscale running, with MagicDNS + HTTPS certs enabled and the `funnel` node attribute ([setup](https://tailscale.com/kb/1223/funnel)). Run `tshare doctor` to check all of it.

## Use

```sh
tshare report.pdf                      # public secret link, Ctrl-C to stop
tshare -p hunter2 -e 24h ~/Designs     # password + 24h expiry, browsable folder UI
tshare --once secrets.env              # link dies after first download
tshare -z -e 1w ~/Photos/trip          # folder as one .zip, lives a week
tshare -u -e 2d                        # inbox: others upload files TO you
tshare -i                              # blackhole inbox: count uploads, keep nothing
tshare --room standup                  # video room on your local MiroTalk (auto-started)
tshare --call                          # the link IS a built-in 1:1 video call
tshare --p2p big.iso                   # ⚡ direct browser-to-browser transfer + fallback
tshare --rar --p2p movie.mkv           # split into 1.4 GB RAR volumes → per-part ⚡ P2P (iPhone-sized)
tshare --hub                           # 📱 homescreen-style 2-way remote (upload · grab URLs · browse)
tshare dash                            # 📲 iOS-home-screen web UI of ALL your shares (auto-password)
tshare ollama -p key                   # 🦙 your local Ollama: API + chat page, the password is the API key
tshare tui                             # everything at a glance in the terminal: shares, links, options
tshare -w                              # any share in three steps: platform, type of share, options
tshare --allow-upload -p pw ~/proj     # collaboration: browse + upload, password-gated
tshare -g game.html                    # 🎮 host a GIGA-NET/1-L multiplayer game over the internet:
                                       #    auto-opens as host, join link printed + on your clipboard
tshare -l -g game.html                 # ^ same but LAN-only (no Tailscale; no STUN)
tshare a.pdf b.png notes/              # multiple items → combined listing
tshare -t plan.md                      # tailnet-only (tailscale serve, not public)
tshare --max-rate 2M report.iso        # throttle served bandwidth to ~2 MB/s
tshare -b bigfile.iso                  # background; manage with ls / set / rm
tshare ls                              # active shares
tshare rm bigfile.iso                  # stop one, by name or id (rm --all stops all;
                                       #    plain `tshare rm` when only one is running)
tshare extend bigfile.iso              # double the time left (or: extend bigfile.iso 3d)
tshare panic                           # kill ALL shares NOW & wipe every token
tshare peer add                        # another machine keeps copies, for when this one is off
```

yt-dlp built in — just hand tshare a video URL and it downloads, then shares:

```sh
tshare "https://youtu.be/…"                    # → iOS-ready H.264/AAC mp4 link
tshare -a "https://…"                          # audio only → mp3 (--yt-audio)
tshare --playlist "https://…/playlist?list=…"  # whole playlist → folder share
tshare --yt-format "bv*+ba/b" "https://…"      # custom -f passed to yt-dlp
tshare --yt-args "--cookies cookies.txt" "https://…"   # extra raw yt-dlp args
tshare -b "https://…"                          # download + serve in background
```

For a single video the link and QR print **immediately** — the download runs in the background, and anyone who opens the link early gets a self-refreshing "downloading… N%" page that turns into the file once it's ready. (Playlists, which become a folder, still publish only after the fetch finishes.) The default picks already-MP4/M4A streams and remuxes to a clean MP4 container so it streams and seeks on iOS. A URL is auto-detected; force it with `-Y`. Needs `yt-dlp` on PATH (`brew install yt-dlp`); `tshare doctor` checks for it.

Pipes — share any command's output once it finishes (EOF starts the share):

```sh
yt-dlp -o - "https://…" | tshare - --filename video.mp4   # manual pipe variant
tar czf - project/ | tshare - --filename project.tgz -e 2h
# without --filename the type is sniffed (mp4/webm/mp3/png/zip/…) and auto-named
```

Change a running share without restarting it:

```sh
tshare set a1b2c3 -p newpw      # add/rotate password (--no-password clears it)
tshare set a1b2c3 -e 3d         # new expiry, counted from now (-e never clears)
tshare set a1b2c3 -n 10         # max downloads
tshare set a1b2c3 -x            # DOUBLE the time remaining (never = no-op); -x 2d adds two days
tshare extend a1b2c3 2d         # the same as set -x 2d
tshare info a1b2c3              # live stats (downloads, uploads, uptime) as JSON
```

**Naming a share.** `rm`, `set`, `extend` and `info` take a share's id, what it shares (`report.pdf`, `Photos`), or the start of either: `tshare set rep -e 2d`. A whole id or name wins over the start of another. When what you typed fits several shares nothing is changed or stopped, and they are listed so you can say which. When only one share is running it needs no name at all: `tshare rm`, `tshare extend 1d`, `tshare set -p newpw`.

**The same words everywhere.** `tshare set`, `tshare extend` and what you type at a running foreground share all read one list: `-p <password>`, `--no-password`, `-e <time|never>`, `-x [time]`, `-n <downloads>`. Several can be given at once (`tshare set rep -n 3 -p pw`), and they are checked before any is applied: one bad value changes nothing.

### Help that fits a screen, and Tab

`tshare` alone prints what is shared now and a screen of the commonest commands. The rest is by topic or by word:

```sh
tshare help                     # the short one
tshare help trust               # one section, with examples (topics: tshare help topics)
tshare help zip                 # every option that mentions "zip"
tshare ollama --help            # the same, for a command
tshare help all                 # everything
```

A mistyped option gets a line, not the whole help: `tshare --expirse 2d x` answers `there is no option --expirse — did you mean --expires?`, and `tshare lst` asks whether you meant `tshare ls`.

Tab completion covers commands, options, help topics and, after `rm`, `set`, `extend` and `info`, the shares that are running (by id and by name). It asks the binary itself, so it never goes stale:

```sh
source <(tshare completion zsh)      # in ~/.zshrc, after compinit
source <(tshare completion bash)     # in ~/.bashrc
tshare completion fish | source      # in ~/.config/fish/config.fish
```

Emergency stop: `tshare panic` SIGKILLs **every** running share, tears down all funnel mounts, and wipes all local state (share records, `--persist` records, control sockets) so no token survives — the big red button when a link leaks.

Reach: a normal share is reachable three ways at once — the **public internet** (Funnel), your **tailnet** (same `https://<host>.ts.net/<token>` URL, since Funnel is built on Serve), and your **local network** directly at `http://<lan-ip>:<port>/<token>` (printed as the `lan` line — faster, no internet round-trip). The LAN URL is gated by the same secret token; a direct hit without it gets no answer at all. Use `-t` for tailnet-only, `--no-lan` to drop the LAN path, or `-l/--local` for LAN-only with no Tailscale at all.

Public-DNS caveat: a Funnel link is only *actually* public if `<host>.ts.net` resolves on the **public internet** — occasionally Tailscale reports Funnel "on" (cert + attribute present) but hasn't published the DNS record, so links silently work on your tailnet and NXDOMAIN for everyone else. tshare checks this: `tshare doctor` reports "funnel DNS resolves publicly", and a share warns at startup if its link won't resolve off-tailnet. The fix is Tailscale-side — run `tailscale funnel reset`, then restart your shares so the mounts (and the DNS record) are re-published, and confirm HTTPS + Funnel are enabled in the admin console. (Avoid a bare `tailscale up`: it re-applies *only* the flags you give it and can silently drop an exit-node or other settings.)

Media: images, video and audio open in a clean, full-size player page (iOS-friendly — `playsinline`, correct MIME types, byte-range streaming, no quirk-mode mini frame). The raw stream lives at `?raw=1`, `?dl=1` forces download, and folder pages have a ⬇ per row. `--inline` forces in-browser viewing for every type. Non-browser clients (curl, wget) always get the bytes, never the player HTML.

Receiving end needs nothing but a browser or curl:

```sh
curl -OJ  https://<host>.ts.net/<token>/report.pdf            # download
curl -u :pw -F f=@notes.txt https://…/<token>/__upload        # send a file
curl -o all.zip https://…/<token>/__zip                       # folder as zip
```

## Clean up after crashes: `tshare cleanup`

A share that's killed hard (`kill -9`, a crash, a power cut) can't tidy up after itself, and leaves things behind: a **Tailscale mount that points at nothing**, so visitors to that link get an error page; a record of a share that's gone, plus any server it had started; and half-finished downloads in `~/.tshare/tmp`. `tshare cleanup` finds and removes them:

```sh
tshare cleanup -n     # show what it would remove, change nothing
tshare cleanup        # remove it
```

It only removes what is provably dead. A mount goes only when nothing is listening behind it **and** it's recognisably tshare's: a random-token path, or one a tshare record names. A dead mount that doesn't look like tshare's (say `/my-dashboard`, or one you made with `tailscale serve` yourself) is listed with the command to remove it by hand, and left alone. A download that's still being written survives even when its share isn't up yet, and `--persist` resume records are never touched, because they're how shares come back after a reboot.

## Point and click: `tshare gui`

`tshare gui` opens tshare in your browser. Pick a file or folder with your system's own chooser (or paste a path or URL), tick what you want — **survive reboots**, password, expiry, publish at the root, tailnet-only, uploads, or anything from the full option list, each explained — and press **Share**. Folders with a website or app are detected and offered website mode. The command it adds up to is shown live, so the GUI doubles as a way to learn the flags.

Below that, every running share: copy, open, QR code, stop. Two switches in the header turn the **dashboard** on and off (its link and password shown right there) and install or remove the **reboot-restore agent** that brings `--persist` shares back after a restart.

Shares started from the GUI run in the background, so closing the tab or quitting `tshare gui` never stops them. The GUI listens on `127.0.0.1` only, behind a random secret path, and refuses cross-site requests and DNS-rebinding tricks — a web page you visit can't use it to publish your files. `--no-open` prints the address instead of opening a browser; `go build -tags nogui` leaves it out entirely.

## AI agents: `tshare mcp`

`tshare mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server, so Claude Code, Claude Desktop or any MCP client can share files, publish sites, and list, change and stop shares for you — fenced by options *you* set (`--allow <dir>`, `--tailnet-only`, `--read-only`), with short default expiries for anything an agent creates:

```sh
claude mcp add tshare -- /usr/local/bin/tshare mcp --allow ~/Shared
```

**[AI.md](AI.md)** covers setup for each client, every tool, the safety model, and the plain command-line interface for agents that run shell commands instead.

## Everything at a glance: `tshare tui`

`tshare tui` is tshare in the terminal, by keyboard or mouse, with no cursor to move: everything on the screen has a key of its own, shown beside it. At the top, every running share on one line: an emoji for each address it answers on (the link itself, shown by what it shares: 📄 📁 🎬 🌐 📥 🦙…; then 🏠 the LAN address, 💾 the direct download, 🎮 a join link), **click an emoji to copy that link**, plus its expiry and open / QR / stop. Below, a new share started right there: the target (type it, or drop a file onto the window) and the options people reach for. No row is blank, and the command it adds up to is shown live on a row of its own. The dashboard and the reboot-restore agent are switches in the header.

**The keys are the flags.** `p` is `-p`, `t` is `-t`; any other flag is `-` and the first letters of its words (`-pe` is `--persist`, `-cb` is `--copyparty-bin`), taken the moment the letters fit only one. `r` and `k` start the Reticulum and passkey flags, then the first letter of the rest: `k` `t` is `--k-trust`, `r` `n` is `--r-notify`. Press a value's key again for its common values (`e` `e` is `--expires 1d`). What isn't a flag has a capital, a digit or a sign: Space types the target, `w` opens the three steps below, ⏎ shares, `$` edits the command and `C` copies it, `1`–`9` copy a share's links and then `o` `q` `x` open it, show its QR code or stop it, `D` is the dashboard, `A` the reboot-restore agent. `?` lists every key, Esc quits. A password, generated, plus a day's expiry is `p` ⏎ `e` `e` ⏎. The `$ tshare …` line is editable too: type or paste a whole command and the boxes follow. [docs/wizard-plan.md](docs/wizard-plan.md) has the design and the measurements. Flags you type after it come pre-ticked (`tshare tui -p pw ~/blog`), passwords stay masked, and shares it starts run in the background, so quitting takes nothing down. Over SSH, copying goes through your terminal (OSC 52), so it lands on the machine you're sitting at. With no terminal (`tshare tui | less`) it prints the same information as text.

### Any share in three steps: `tshare -w`

`tshare -w` (or `w` on that screen) builds a share in three steps, a screen each, and **Space is next**:

1. **Platform**: where the link works and who it lets in. The internet (Tailscale Funnel), your tailnet or this network only, with the LAN beside either; the link and its alerts sent over a Reticulum mesh; passkeys in front of it. Under the rows is a picture of what they add up to: a line for each way in, and whom it lets through.
2. **Type of share**: what is behind the link. Files, a website, a server that is already running, an app started by its command (`tshare run -- …`), a download, an inbox, a hub, a video room, a call, Ollama, and the rarer ones. A type that is of something asks for it (a path, a URL, a command), and says what it turned out to be: `a folder · 12 things in it · static`.
3. **Options**: every other flag, a line each, with its key, its flag and a few words on what it does.

A bar on top shows the three all the time: which one this is, and what each holds so far (`🔒 tailnet 🏠 📡` · `🚀 npm start` · `-p •••••• -e 1d`). In steps 1 and 2 every row has a letter, and the letter ticks it: the letter of its flag where that is one (`t` is tailnet, `l` LAN only, `s` a server, `u` an inbox), `r` or `k` and a letter for the mesh and the passkeys (`k` `t` is `--k-trust`), and one of its own otherwise (`i` internet, `f` files, `b` a website, `a` an app, `d` a download, `m` a room). Any other letter is its flag in all three, so `p` sets a password from anywhere. ⌫ is the step before, and ⏎ shares what the three add up to from any of them (`!` runs it in this terminal, `C` copies the command). Once it is shared, the screen shows it among the shares. Flags given after `-w` come ticked, and a folder with a site in it starts as a website. With no terminal (`tshare -w | cat`) the three steps are printed as text.

Above the command, a line says in words what ⏎ will do (`⏎ Shares report.pdf · for anyone with the link · for 15 days`), and while something is being done, the last line says what, and for how long already.

### Your computers: `P`

`P` on either screen shows [your computers](#your-computers-tshare-computers): a line for each, what it does for the others, and in ⚠ what is left to do. `a` adds one in three steps (what it is for, the one command to run there, and what happens as it joins), and `u` updates the iPhone's apps now, each step on the screen as it happens. ⌫ goes back.

The option list keeps no copy of its own: the rows come from tshare's real flag set, the explanations from `--help` and the keys from the flag names, so it can't fall out of date, and a test fails if an option ever ships without an explanation.

## Share a running server (`-s`)

`-s` / `--server` reverse-proxies an already-running local server over the funnel — dev servers, notebooks, any `http://localhost:PORT`. A localhost URL is auto-detected as a server (so it's proxied, not downloaded by yt-dlp). tshare's token/password/expiry/limits sit in front; the upstream's `Host` header is rewritten so dev-server host checks pass, and WebSockets/HMR pass through.

```sh
tshare -s http://localhost:8000        # share a server explicitly
tshare http://localhost:5173           # localhost URL → auto-proxied (Vite, etc.)
tshare -s http://localhost:3000 -p pw  # password-gate it
tshare -s http://192.168.1.9:9000      # any reachable host:port with -s
```

The app is served under `/<token>/`, so **relative asset paths** work out of the box. Root-absolute ones (`/assets/…`, what Vite and webpack emit by default) need either `--root` — `tshare -s --root http://localhost:5173` publishes at `https://<host>.ts.net/` and the app works unchanged — or your dev server's base path set to the share path (`base`/`publicPath`, paired with `--s-name` for a stable prefix).

## One-stop hosting: run & expose any local server

Beyond proxying an already-running server (`-s`), tshare can **launch** a server and expose it — one command from "a folder with code" to "a public HTTPS link", with the token/password/expiry gate in front:

```sh
tshare run -- npm start                      # run any command; its port is auto-detected
tshare run --port 8000 -- python3 -m http.server 8000
tshare host ~/myapp                          # auto-detect the stack in a folder and host it
tshare host ~/site --tmux -p pw              # …in tmux, password-gated
```

`tshare host` sniffs the folder — `package.json` → node (`npm start` or `server.js`), a lone **`.js` server** (no `package.json`) → `node <file>`, `compose.yml` → `docker compose up`, `app.py`/`manage.py` → python, `index.php` → PHP's built-in server, `index.html` → a static `--site`. A `.js` file only counts as a server if it actually starts one (`createServer`, `Bun.serve`, or `.listen(` next to an `http`/`express`-style import) — browser assets are served, never executed — and when a folder has both a server and an `index.html`, the server wins, because it can serve that page itself on the same path (see [`examples/`](examples)). The upstream **port is auto-detected** (tshare watches which port the process opens, via `lsof`) so you rarely pass `--port`; a `--port` that's already taken is reported as a conflict. tshare **bundles no runtimes** — if `node`/`python`/`docker` is missing it just tells you the `brew install` to run. Under the hood this is the same managed-server engine `--room` (MiroTalk) uses, so it inherits health-checks, WebSocket pass-through, and clean shutdown.

### Watch them in tmux (`--tmux`)

`--tmux` launches each managed server (`run`/`host`/`--room`) as a window of one shared **`tshare`** tmux session — foreground in its pane, attachable, with a crash left visible (`remain-on-exit`) and output teed to a log:

```sh
tshare host ~/api --tmux        # → window 'host-api' in session 'tshare'
tshare tmux                     # list the servers in one view + the attach hint
tmux attach -t tshare           # watch/control them all
```

### Keep them running: LaunchAgent / brew service

`tshare agent install` writes a macOS **LaunchAgent** that runs `tshare resume` at every login (restarting shares you saved with `--persist`), and loads it via `launchctl`:

```sh
tshare agent install                 # run `tshare resume` at login
tshare agent install -- --hub ~/Drop -p pw   # bake a specific share in (KeepAlive-restarted)
tshare agent install --print         # just emit the plist (don't load it)
tshare agent status / uninstall
```

It's shaped like what Homebrew generates, so once tshare is installed from a tap the same thing is available as `brew services start tshare` (see the `service` block in `Formula/tshare.rb`). On Linux, `tshare agent` points you at the equivalent `systemd --user` one-liner.

**What a resumed share keeps.** `--persist` records the share's *identity*, not just its command, so `tshare resume` brings back **the same link**: same secret token, same backend port, and the same absolute expiry (changing it live with `tshare set -e` updates the record too, so a restart restores what the share is *now*). A share whose deadline passed while the machine was off is dropped instead of resurrected. Resume also waits for `tailscaled` before restarting funnel/serve shares — at login it otherwise races the daemon and dies with "tailscale not ready" — and reaps any upstream server orphaned by an unclean shutdown, which would otherwise still be holding the port. Links you handed out before the reboot keep working.

A share stopped **on purpose** — Ctrl-C, `tshare rm`, an expiry — is forgotten and stays gone. A share still running when the **machine** goes down keeps its record: at shutdown the OS SIGTERMs every process, and tshare treats that as "I'll be back", not "forget me".

You don't have to set anything up: the first `--persist` share **installs the login agent itself** (it says so, and `tshare agent uninstall` undoes it), because a resume record restores nothing unless something runs `tshare resume` for you. One thing to know: the agent runs at **login**, not at boot, so a Mac that reboots to the login window restores shares once you log in. On Linux there's no launchd, so tshare tells you to run `resume` from your own session startup instead.

### On demand: a server runs only while its link is used (`-d`)

A media server, a file manager or a video room that sits idle still holds its RAM and wakes the CPU. So a server tshare starts — an app (`run`, `host`), copyparty behind a folder, a MiroTalk room — is **stopped after 90 minutes with nobody there**, and started again by the next visitor. That is the default: nothing to ask for. `-d` changes how far it goes:

```sh
tshare run --port 8096 -- jellyfin        # starts now; stopped after 90 idle minutes, woken by the next visitor
tshare run -d --port 8096 -- jellyfin     # asleep until the link is opened: Jellyfin, only while somebody watches
tshare -d 10m ~/Music                     # copyparty behind a folder, until it sat closed for 10 minutes
tshare -d never --room                    # the old way: MiroTalk up for as long as the share
tshare -s http://localhost:8096 -d \
       --d-start 'docker start jellyfin' --d-stop 'docker stop jellyfin'   # a server something else runs
```

| | starts | stops |
|---|---|---|
| no flag | with the share | after 90 minutes with nobody there |
| `-d [idle]` | with its first visitor, once it has been timed | after the idle time (90m for `-d` alone) |
| `-d never` | with the share | with the share |

The link is tshare itself, which stays up and costs next to nothing. Behind it:

- **Every start is timed.** tshare times how long a server takes — until it answers a request, not only until its port opens. That time is the length of the loading bar. It's kept in `~/.tshare/startup.json`, and every later start pulls it halfway to what was just seen. With `-d`, a server that has been timed starts asleep: the share is up at once and nothing runs until the first visitor. (The first time `-d` meets a server, it starts it once, to check that it starts at all.)
- **A browser gets a loading page.** Its bar runs to 90% over the time a start takes and creeps after that, so it never claims to be done before it is. The page asks tshare once, and loads the app the moment it's up. (It's a `503` with `Retry-After`, so nothing keeps it as if it were the app's own page.) A server that starts in under a second, as copyparty does on most machines, has no loading page: the browser waits that moment and gets the app. If it then takes twice as long as it should, the page comes after all.
- **Everything else is held.** An app's API call, a WebDAV client, `curl`, a page's own `fetch`: the request waits, and the server answers it once it's up. They only see a slow first reply, so Jellyfin's apps and copyparty's clients need nothing new. Some servers show their front page before the rest works (Jellyfin's API says `503 … is loading` for another two seconds or more): for the first 20 seconds after a wake, a `GET` that gets a `503` is asked again until it gets an answer. tshare looks for the server often enough to add about a fiftieth to its start (a little more for an app that picks its own port, which has to be looked up).
- **Somebody is there** while a request is in flight — a stream, a download, an open WebSocket — and for the idle time after the last one: 90 minutes, or say it (`-d 30s`, `-d 2h`). Only links count: an app you also open straight at `localhost:3000` looks idle to tshare, so give a server you work on directly `-d never`. A second link does count: `tshare -s http://localhost:3000/part/`, to an app another share here runs, goes in through that share, so it keeps the app up and wakes it like the first (0.04 ms a request; `tshare` says so when it starts). Then the server is stopped as it is when the share ends, and `tshare ls` says `asleep`. One that crashes is asleep too: the next visitor starts it again.
- **Only who has the link wakes it.** The password and the passkey check come first, so a stranger starts nothing. A MiroTalk room sits at the root of your node, where there's no secret path: there, only a browser that has opened the secret link (or the room's join link) wakes the room or keeps it up, and a scanner that finds the address gets nothing while it sleeps. `--root` has no secret link at all, so with `-d` give it `-p` or `--k-lock` (tshare says so); without them it is woken by whatever finds the address, and so stays up.

Not everything sleeps. Uptime Kuma stays up (asleep, it would watch nothing), a server tshare didn't start (`-s`, a MiroTalk that was already running) is never stopped unless you say how, and behind a plain file or site there is no server to stop: with `-d`, tshare says so and shares as usual. To make another idle time, or `never`, the rule for every share, put `on-demand = 30m` in `~/.config/tshare/config` (a time there is `-d <time>` for every share: one that has been timed starts asleep). `--d-start` should return once the server is on its way (`docker start`, `systemctl --user start`, `brew services start`); a command that *is* the server goes after `tshare run -d --`.

## Video rooms (local MiroTalk, auto-managed)

`--room` turns a secret link into the door to a [MiroTalk](https://github.com/miroslavpejic85/mirotalk) video room running **on your own machine**. One-time setup, then it's fully automatic:

```sh
tshare room install        # once: clones MiroTalk from GitHub into ~/.tshare/mirotalk
                           # (or --mirotalk-dir <path>, remembered in your config), copies
                           # its .env/config templates, installs deps (npm ci) — no Docker
tshare --room standup      # every time after: tshare starts MiroTalk (if it isn't
                           # already running), health-checks it, exposes it at your
                           # funnel ROOT, and prints the token-gated room link
```

The landing page has a **Join call** button and an optional display-name field; your `-p` password, `-e` expiry and the unguessable token decide **who reaches the join button**. The join URL is MiroTalk's documented `…/join?room=<name>` form. (If your MiroTalk's `server.js` has been changed to take the room from a signed token, tshare notices and seals the room and the visitor's name in the link instead: `…/join?token=…`. It signs with `--mirotalk-jwt-key`, else the `JWT_KEY` in MiroTalk's `.env`, else — where that is still the published example — a key of this machine's own, kept in `~/.tshare/mirotalk.key`.) Room ids are random and unguessable unless you name one (`Team Sync` → `Team-Sync`). `?go=1` on the share link skips the landing page and 302s straight into the call. When the share stops, the MiroTalk it started stops with it (a MiroTalk you started yourself is reused and left alone); `tshare panic` reaps it too. Media never touches the server — MiroTalk P2P is mesh WebRTC, so the local instance only carries **signaling**; tshare runs it with `NODE_ENV=production`, and with its analytics off (`STATS_ENABLED=false`): they would load a script from `stats.mirotalk.com` into the room's page, whose address names the room.

`--mirotalk-url https://meet.mycorp.com` points at a remote self-hosted instance instead; `tshare room status` shows what's installed/running. Caveats: MiroTalk needs the funnel **root** path (it's mounted at `/`, coexisting with token-path shares; if something other than tshare is already served there, tshare says so and leaves it alone), and expiry/revocation gates *new* visitors — people already in the room hold the room URL.

## Share your Ollama (`tshare ollama`)

`tshare ollama` puts the [Ollama](https://ollama.com) on this machine behind a tshare link, so someone else can use your models without an account, a port forward or anything installed:

```sh
tshare ollama -p key                              # API + chat page; "key" is the API key
tshare ollama -p key --ollama-models gemma4       # only this model can be used or seen
tshare ollama -p key --ollama-max-tokens 50000 -e 1d   # stops after ~50k generated tokens, or a day
```

- **Forwarding.** Ollama's whole API passes through tshare's gate (secret path, password, expiry), streaming included. If Ollama isn't running, tshare starts it and stops it again with the share. `--ollama-url` (or `$OLLAMA_HOST`) points at an Ollama somewhere else.
- **The password is the API key.** It's accepted as `Authorization: Bearer`, `X-Api-Key` or a browser login, so OpenAI-style clients need only `<link>/v1` and the key, and Anthropic-style clients `<link>` and the key.
- **Safe by default.** Asking questions and listing models pass; pulling, creating, copying, pushing and deleting models are refused unless you add `--ollama-admin`, and so is any endpoint tshare doesn't recognise.
- **A model allow-list.** `--ollama-models a,b` limits which models can be used, and the model lists only show those.
- **A chat page.** Opening the link in a browser gives a small streaming chat, so the other person needs nothing at all.
- **A token budget.** `--ollama-max-tokens` stops the share once about that many tokens have been generated; `<link>/__usage` shows what each model has used so far.

Browsers' cross-site headers are stripped before Ollama sees them, so Ollama's own origin check never gets in the way, and the key is never passed on to it. `go build -tags noollama` leaves the module out.

## Pair Syncthing devices with one command (`tshare syncthing`)

Pairing two [Syncthing](https://syncthing.net) devices by hand is a round trip: copy a device ID across, add it, accept the other one back on the first machine, then share each folder and accept that too. `tshare syncthing` makes the Syncthing on this machine an invite link, and a device that joins runs one command:

```sh
tshare syncthing                            # an invite to every folder Syncthing has here
tshare syncthing ~/Notes                    # to this folder only (new to Syncthing: it is added first)
tshare syncthing ~/Notes --ro -n 3 -e 1d    # copies to receive, for three devices, for a day

curl -fsS https://<node>.ts.net/<token>/join.sh | sh    # on each device that joins: any Mac or Linux
tshare syncthing join https://<node>.ts.net/<token>/    # the same, where tshare is installed
```

- **One command, both ends.** It adds this machine to that device's Syncthing, adds the folders there, and tells this machine who joined — which adds the device here and shares the folders with it. Nobody clicks "accept" anywhere. The folders go under the home folder there; `… | sh -s -- ~/Sync` or `tshare syncthing join <link> ~/Sync` puts them somewhere else.
- **All your devices.** Run the same command on each. This machine is their introducer, so devices that join meet each other as well; `--syncthing-solo` pairs each with this machine only.
- **Nothing is replaced.** On either side a device Syncthing knows already is left exactly as it is, and a folder that is there already keeps its place and settings: `tshare syncthing join` adds the new device to it, and the script leaves it for Syncthing to ask about. The command can be run again; it does what is left to do.
- **No shell there?** In a browser the link is a page with this machine's device ID to add on a phone or Windows, and a box for that device's own.
- **Still a tshare link.** Whoever has it can join those folders, so it has the usual gates: `-n` devices, `-e` expiry, `-t` tailnet only, `-l` LAN only, and `-p` (`curl -fsS -u :<password> … | sh`, or `tshare syncthing join <link> -p <password>`). Each join is logged and raises a notification.

tshare talks to Syncthing's REST API on this machine, with the address and key from Syncthing's own `config.xml` (`--syncthing-url` and `--syncthing-key` say otherwise), and only ever adds: a device, a folder, a device on a folder. Nothing you sync passes through tshare: once paired, Syncthing does what it always does. `go build -tags nosyncthing` leaves the module out.

## Off-grid: messages over Reticulum (`tshare r`)

`tshare r` (or `tshare rns`) puts tshare on a [Reticulum](https://reticulum.network) mesh: LoRa radios through `rnsd`, or UDP on the LAN, with no internet. It speaks LXMF, the messaging format of Sideband, NomadNet, MeshChat and pyxis, so you can text those apps and they can text you.

```sh
tshare r                                    # your address (made on first use), announced
tshare r listen -b                          # receive in the background: printed, notified, logged
tshare r trust                              # swap addresses in person: a QR code and a six-digit code
tshare r send <who> "on my way"             # a message; <who> is an address or a trusted name
tshare r put <who> notes.txt                # a small file (up to 1 MB) as an attachment
tshare --r-send <who> -p pw report.pdf      # share, and message the link and password
tshare --r-notify <who> --allow-upload ~/drop   # its alerts (uploads, downloads, bad passwords) as messages
tshare r listen --control <who>             # they may text: ls, stop <id>, extend <id> 1d
tshare r listen --page --page-allow trusted # your shares as a NomadNet page, for the addresses you trust
```

- **Where it connects.** A running `rnsd`'s shared instance by default, so tshare reaches whatever radios and nodes `rnsd` has. Without one it uses UDP port 4242 on the LAN. `--udp`, `--tcp host:port`, and `--network-name`/`--passphrase` (interface access codes) pick explicitly; the same keys can go in `~/.tshare/rns/config`.
- **Everything a peer may ask for.** Messages travel as one encrypted packet, over a Link, or as a Resource when they're large, whichever fits. tshare pays the proof-of-work stamp a peer asks for, encrypts to a peer's announced ratchet key, and can ask for stamps itself (`--stamp-cost`, `--enforce-stamps`).
- **Trust is swapped in person.** `tshare r trust` puts your address on screen as a QR code (an `lxma://address:key` link, the form LXMF apps such as Columba use for a contact) with a six-digit code. Whoever sends you that code as a message, from any LXMF app or with `tshare r trust <address> <code>`, is trusted from then on: a name you can use anywhere an address goes, a ✓ on their messages, and a place on `--page-allow trusted`. The message is encrypted to you and signed by them, so the code proves they were looking at your screen. The offer is good once, for ten minutes, unless you give a limit (`tshare r trust 5x,1d`); five wrong codes close it. Remote control is separate and has to be said: `tshare r trust --control`. `tshare r trusted` lists them, `tshare r untrust <name>` ends it. On a share, `--r-trust 1x` makes the same offer and sends the share's link to whoever takes it.
- **Off by default, and narrow.** Remote control answers only the addresses in `--control` (or trusted with `--control`), only with `ls`, `stop` and `extend`, through the same exact-id checks as the GUI and MCP server. Anyone else's text is just a message. The page shows only titles and links, and with `--page-allow` only to those identities.
- **Airtime is rationed.** `--r-notify` sends the first alert at once, then gathers the rest for a minute into one message, and sends at most 20 an hour.
- **What it isn't:** a way to open a share over the mesh. No browser speaks Reticulum; the links still go over Tailscale, and Reticulum carries messages about them.

Received messages go to `~/.tshare/rns/messages.jsonl` and the last few appear in `tshare tui`; files land in `~/.tshare/rns/inbox`. The identity key (`~/.tshare/rns/identity`) is readable only by you and never leaves the machine; the addresses you trust are in `~/.tshare/rns/trusted.json`. It's standard library Go like the rest, checked byte for byte against the reference implementation (see Testing). `go build -tags norns` leaves it out.

## Passkeys in front of anything (`tshare k`)

`--k-lock` puts a passkey sign-in in front of a share: a file, a folder, a site, or an app tshare is proxying. Only devices you've trusted get in, with Face ID, a fingerprint or a security key, and nothing to type or leak. That makes it safe to publish things that were never meant to face the internet with only their own login, like Jellyfin, or a video room.

```sh
tshare --k-trust                                  # make a device trusted, and share nothing: a link and its
                                                  # QR code; whoever opens it makes a passkey (also: tshare k trust)
tshare --k-trust 5x,1d --k-name family            # …good for five devices, for a day
tshare -s http://localhost:8096 --root --k-lock   # Jellyfin, for trusted devices only
tshare --room standup --k-lock                    # a MiroTalk room, the same
tshare --k-trust --k-name alice ~/album           # on a share: lock it, and print alice's way in
tshare --k-only alice,bob report.pdf              # those two and nobody else
tshare k                                          # the passkeys you trust, and when each was last used
tshare k untrust alice                            # ends it, signed-in sessions included
```

- **Trusting a device is a link you show them.** `tshare --k-trust` on its own does only that: it prints a trust link and its QR code, shares nothing, and ends when the link does. Opening the link makes a passkey on that device, and the device is trusted from then on, on every locked share on this machine. With something to share, `--k-trust` also locks that share. The link is good once, for ten minutes, unless you give a limit: uses, time, or both (`--k-trust 3x`, `1d`, `"1d,5x"`). It then closes by itself, and `tshare ls` and `tshare tui` show it while it's open.
- **What tshare keeps** is each passkey's public key and name, in `~/.tshare/passkeys.json`. The private key never leaves the device. Sign-in checks the signature, the site it was made for, and the device's use counter.
- **It adds to the link, it doesn't replace it.** The secret path and `-p` still apply; the passkey is one more thing a visitor must have. A session lasts seven days in that browser, and its cookie is removed before a request reaches the app behind.
- **What it needs.** A browser, on the `https://` link (or `localhost` with `--local`): browsers only offer passkeys on secure pages, so the plain-HTTP LAN address can't sign in. Apps that aren't browsers (a TV's Jellyfin app, `curl`) can't either.

`go build -tags nokeys` leaves it out. It's standard library Go: no WebAuthn package.

## One style for who gets in

Three things can let someone in. Each has a letter, its flags start with that letter, and in `tshare tui` its keys do too.

| | What's trusted | On a share | By itself |
|---|---|---|---|
| `s` | whoever holds the secret link | `--s-name`, `--s-len` | |
| `r` | a Reticulum address | `--r-send`, `--r-notify`, `--r-trust` | `tshare r trust` · `trusted` · `untrust` |
| `k` | a device's passkey | `--k-lock`, `--k-only`, `--k-trust`, `--k-name` | `tshare k trust` · `trusted` · `untrust` |

`--r-trust` and `--k-trust` are the same act for two kinds of identity: an offer you make in person, as a QR code. Each works on its own (`tshare --k-trust` adds a device and shares nothing), and takes the same optional limit (`1x`, `10m`, `"1d,5x"`; once within ten minutes if you give none). `--name` and `--token-len` still work as the old names of `--s-name` and `--s-len`.

## Strangers get no answer, and guessers are banned

A wrong link isn't answered: no 404, no page, no header, nothing that says a server is there. That holds for the root of your node too. Tailscale answers addresses it doesn't know with a 404 of its own, so while anything is shared, one share also holds the root, only to say nothing there. When that share stops, another takes over; the last one gives the root back. A `--root` share, a room, Kuma or something you mounted there yourself comes first.

- **On a valid link**, people still get ordinary pages: "not found", "expired", a password prompt. What only scanners ask for (`/.env`, `/.git/config`, `/wp-login.php`…) gets no answer there either, unless you really share a file by that name.
- **Rooms and Kuma**, which have to live at the root, answer only visitors who came through the secret link, a room's join link, or your tailnet.
- **Five different guesses in ten minutes** (wrong links, passwords, passkeys, trust codes) and that address is banned for a day: no share on this machine answers it, not even at the right link. Reloading one old link counts once. Three banned neighbours, and it is their whole range (a `/24`; for IPv6 a `/64` counts as one visitor, a `/48` as the range). Your tailnet, this machine and its own addresses are never banned that way.

```sh
tshare ban                              # who is banned, why, for how long
tshare ban 203.0.113.0/24 -e 7d         # a range, by hand (for good without -e)
tshare unban 203.0.113.7                # let them in again; --all for everybody
tshare --ban 7d report.pdf              # ban for a week instead of a day; --ban never: don't
```

The list is `~/.tshare/bans.json`, and a change to it counts in every running share within a second. This does the job of [fail2ban](https://github.com/fail2ban/fail2ban), which can't do it here: it works by firewall, and the firewall sees every Funnel visitor as Tailscale. tshare is told their real address.

**What can't be hidden:** `<host>.ts.net` resolves, and Tailscale itself completes the TLS handshake with a certificate that carries your node's name, before tshare hears of the visitor. Someone who already knows the name can tell that a node with Funnel is there, but not whether it shares anything, or what. `tshare doctor` says whether wrong addresses are being ignored.

## Public and tailnet-only side by side

Funnel is on or off for a whole port. A `tailscale serve` on port 443 therefore takes every public link there off the internet, and a Funnel link there would put tailnet-only ones on it. So whichever kind comes second goes to a port of its own (8443, then 10000), and tshare says so; with `--https-port` it refuses instead. After a restart, `tshare resume` starts the public ones first, so they keep port 443. If something else did it, `tshare doctor` lists the public links that are off the internet.

## Peers: copies on another machine (`tshare peer`)

A peer is another machine of your tailnet that keeps copies of what you share and serves them at its own address, behind the same secret path. Then there is still a link that works while the first machine sleeps, is offline or breaks.

```sh
tshare peer add                 # on the first machine: prints the command for the peer
tshare peer join <code>         # on the peer (tshare installed, same tailnet)
tshare peer                     # on either: what is copied, how far it is, and what isn't, with the reason
```

The code is good once, for ten minutes. From then on each share shows both links (`also …` when it starts, `⧉ also at …` in `tshare ls`). **Give people both**: a Funnel address belongs to one machine, and Tailscale's shared names don't work with Funnel, so no public link can move over by itself.

| | On the peer |
|---|---|
| files, folders, zips, websites | up all the time; changes follow within about ten seconds (a folder with very many files: a little later), and passwords, expiry and `tshare rm` do too |
| apps (`tshare run`, `tshare host`) | after `tshare peer copy <share>` on the first machine and `tshare peer apps on` on the peer: the folder is copied, and the app starts there only while the first is away (it takes over within about a minute), and stops when it is back |
| more than 20 GB | after `tshare peer copy <share>` |
| inboxes and anything that takes uploads, `--once` / `-n` / `--max-bytes`, `--k-lock`, `-s`, rooms, calls, Kuma, Ollama, Syncthing, `-l` | not copied: they can't be in two places, and `tshare peer` says why |

- **It copies one way.** What an app writes on the peer isn't merged back: when the first returns, what changed is put aside in `~/.tshare/peer/changed/`, `tshare peer` points there, and the copy becomes the first one's again.
- **Of an app, only its folder is copied**, hidden files included (not `.git`). A database elsewhere, installed programs and environment variables aren't. If only the connection between the two breaks, the app runs on both until they see each other again.
- **Stopped here, stopped there.** `tshare rm`, Ctrl-C, expiry and `tshare panic` end the copy as well: at once if the two can reach each other, otherwise when they next can, and at the latest when the share expires. A crash or a shutdown isn't a wish to stop, so the copies stay up until the first machine is back.
- **Bans count on both.** Whoever is banned on one machine gets no answer from the other; lift a ban where it was made.
- On the peer, `tshare rm` of a copy keeps it off there (`tshare peer copy <share>` brings it back), and `tshare peer remove` ends the pairing from either side and deletes the copies.

The two talk directly over the tailnet, never through Funnel: the first machine listens on its tailnet address only, with TLS 1.3, a certificate the code pinned, and a key the peer got when it was paired. The peer holds copies of your files, your links and their passwords, so pair only machines you trust as much as this one. If your tailnet has access rules, the peer must be allowed to reach the first machine (its port is in `~/.tshare/peer/peer.json`). Joining installs the login agent on macOS, so that it goes on after a restart; on Linux, run `tshare resume` at login.

## Your computers (`tshare computers`)

One list of your computers, with what each does for the others: which folders [Syncthing](#pair-syncthing-devices-with-one-command-tshare-syncthing) syncs with it, whether it is a [peer](#peers-copies-on-another-machine-tshare-peer), whether it keeps your [iPhone's apps](#iphone-apps-you-build-yourself-tshare-ios) signed, and what is left to do there. `tshare -w`, then `P`, is the same on a screen, with the steps to add one.

```sh
tshare computers                        # who is in touch, and what each does
tshare computers add ~/Notes            # another computer syncs this folder
tshare computers add --iphone ~/Notes   # …and helps to keep the iPhone's apps signed
```

`add` prints one command, `curl -fsS https://<node>.ts.net/<token>/join.sh | sh`, to run on the other computer. It is good once, for an hour, and there is nothing to accept on either side. It is a Syncthing invite, so Syncthing has to be running on both computers. For `--iphone` it also puts tshare in `~/.local/bin` there if it is missing, which works when both have the same system and chip; otherwise it says what to install.

## iPhone apps you build yourself (`tshare ios`)

An app you install from Xcode stops opening after 7 days with a free Apple ID, and after a year with a paid one. `tshare ios` signs and installs it again before that, from this Mac or another of yours, whether the iPhone is on this network or reachable over Tailscale.

```sh
tshare ios add ~/dev/MyApp     # build it, install it, and renew it from now on
tshare ios                     # which apps, until when they open, and what is in the way
tshare ios renew               # build and install now: how a change to the source gets there early
tshare ios bridge -- <cmd>     # any command of Xcode's tools, with a far iPhone within its reach
```

It takes a Mac with Xcode, signed in to your Apple ID, and an iPhone that was connected to that Mac by cable once, with Developer Mode on. An install script of your own can end in `tshare ios record "$APP" "$UDID" "$PWD/install.sh"`; tshare then runs that script with `BUILD_ONLY=1` to build the app.

- **When.** Three days before an app stops opening, it is built from its source as it is then, and installed. If the source doesn't build, the version you have is signed again. A change to the source reaches the iPhone at that point, or when you run `tshare ios renew`.
- **What is in the way is said** by a notification, `tshare ios`, `tshare computers` and `tshare doctor`: Xcode is signed out, the iPhone is locked, off or full (a free Apple ID allows three such apps on a device). It goes on trying, and carries on by itself once that is right.
- **Several Macs.** `tshare computers add --iphone` adds one. The finished apps are kept the same on all of them by Syncthing; the source and the build command stay where they are. The Mac with the source goes first, the next one steps in at two days left if it hasn't, and only one installs.
- **After a restart** it goes on by the same login agent as `--persist`. No app, no process.

**Through Tailscale.** Xcode finds an iPhone by its announcement on the local network, and Tailscale doesn't carry those. When the iPhone isn't here, tshare announces it in its place for as long as the install takes, and passes the connections on to its tailnet address. Only this Mac can use that. Tailscale has to be on on the iPhone, and `tshare ios phone <name>` says which device of your tailnet it is if tshare can't tell. This part leans on how Xcode's tools behave today, and an update to Xcode or iOS can break it. **It is tested against a stand-in iPhone; an install on a real one on another network hasn't been tried yet.** The method is from [RoamRun](https://github.com/mh-mobile/RoamRun) (MIT) and Kevin Paterson's write-up of it; the code here is tshare's own.

## Uptime Kuma monitor (`tshare kuma`)

Expose your [Uptime Kuma](https://github.com/louislam/uptime-kuma) status monitor over the funnel with one command:

```sh
tshare kuma install    # once: clone Uptime Kuma + npm ci + download the prebuilt web dist
tshare kuma            # start Uptime Kuma and expose it (auto-stops with the share)
```

`tshare kuma install` clones Uptime Kuma into `~/.tshare/kuma` (or anywhere — `--kuma-dir ~/dev/uptime-kuma` is remembered in your config), installs its server dependencies, and downloads the prebuilt web dist — no build step, no Docker. It needs `node`/`npm`; tshare bundles nothing and points you at `brew install node` if missing. `tshare kuma` then reuses an instance already listening on `:7702`, or starts the native one on demand and **stops it with the share** — the same managed engine `--room` (MiroTalk) uses. Monitors and history persist in the checkout's `data/` folder, so they survive share restarts. It's mounted at the funnel **root** because Uptime Kuma [can't run under a sub-path](https://github.com/louislam/uptime-kuma/wiki/Reverse-Proxy); the `/<token>/` link is a small landing page with an **Open dashboard →** button (`?go=1` jumps straight there). Only somebody who came through that link gets an answer at the root (as in a room); the exception is `/api/push/…`, which monitors call without one. Behind it, auth is Uptime Kuma's own login — set the admin account on first run. `--kuma-port` if `:7702` is taken; `tshare kuma status` shows install/port state.

## ⚡ P2P direct transfers (`--p2p`) and built-in calls (`--call`)

`--p2p` on a single-file share adds a **browser-to-browser WebRTC DataChannel** path: the visitor clicks *⚡ Direct P2P download* and the bytes flow straight from your machine to theirs — **skipping the funnel relay entirely** when the STUN hole-punch succeeds (most home NATs and many CGNATs, since Funnel-relayed HTTPS is bandwidth-capped while a direct UDP path runs at line speed). The normal HTTPS download stays one click away as the fallback, so nothing can get *slower* by adding `--p2p`.

```sh
tshare --p2p big.iso            # share + auto-open the local ⚡ sender tab
tshare --p2p -p pw big.iso      # password still gates receivers (sender tab uses its own key)
tshare --p2p --turn turn:t.example.com:3478 --turn-user u --turn-pass p big.iso
tshare --call                   # the link IS a 1:1 video call — no MiroTalk, no setup
```

How it works (the Go binary stays stdlib-only): tshare hosts the pages and a tiny token-gated signaling relay; all WebRTC runs in browsers. The **sender side is a local tab** that auto-opens (`--no-open` prints its URL instead) and must stay open — it streams the file from loopback into per-receiver DataChannels with backpressure, shows live per-transfer speed, and heartbeats presence so receiver pages can tell whether ⚡ is available. Receivers stream to disk via the File System Access API (Chromium; other browsers assemble in memory, capped at 1.5 GB). Completed P2P transfers count toward `-n`/`--once`; P2P bytes don't count toward `--max-bytes` (they never ride the funnel). Direct connections need UDP hole-punch — when both ends sit behind symmetric NAT/hard CGNAT it fails cleanly and the page says to use the standard download; configure `--turn` for a guaranteed relay path.

`--call` serves a minimal 1:1 call page (camera/mic, mute, cam toggle, leave) using the same signaling — perfect for "jump on a quick call" without installing anything. Two participants max; the secret link is the room. Needs HTTPS for camera/mic, which funnel/serve provide.

### Big files to a phone: `--rar` volumes

`--p2p` also works on a **folder**, giving one ⚡ row per file. Combine it with `--rar` to make a huge file *receivable on an iPhone*: `--rar` splits the file (or folder) into RAR volumes with `rar` (chunking, not compression — `-m0`), and the share becomes those parts. The default `--rar-size 1400M` is deliberate — it sits just under the ~1.5 GB an iOS browser can hold in memory for a P2P receive, so each part comes down cleanly; the receiver saves every part into one folder and opens part 1 to extract (unrar / 7-Zip / iZip).

```sh
tshare --rar --p2p movie.mkv               # → movie.part1.rar … each with its own ⚡ transfer
tshare --rar --rar-size 700M -p pw big.iso # CD-sized parts, password-gated
```

Needs `rar` on PATH (`brew install rar` on macOS — approve it once in System Settings › Privacy & Security, since rarlab's binary is unsigned; `apt install rar` on Debian/Ubuntu). The receiver page also offers *all parts as one .zip* via the standard download as a fallback.

## Hub — a homescreen 2-way remote (`--hub`)

`--hub` turns a secret link into a phone-friendly **control panel** for one folder — the easiest way to move things on and off your machine from an iPhone or any other computer:

```sh
tshare --hub                 # serves ./tshare-hub as the control panel
tshare --hub ~/Drop -p pw    # any folder, password-gated
```

The page has four tiles: **📤 Send files** (upload from the phone straight to the host), **🌐 Grab a URL** (paste any link — the host downloads it with yt-dlp for sites/videos or a direct fetch for file URLs, with live progress), **📁 Files** (browse, download, or delete what's in the folder), and **📝 Note** (a shared scratch note). It ships a web-app manifest and a generated icon, so **Add to Home Screen** on iOS gives you a standalone, app-like remote. Everything sits behind the same token + `-p` password; expiry defaults to never (it's a standing remote). Web-grabs of private/loopback/link-local addresses are refused (SSRF guard) — it's meant to pull from the public web, not your LAN. Uploads honor `--min-free`; grabs land in the hub folder and appear immediately in the file list.

## Dashboard (`tshare dash`)

`tshare dash` serves an iOS-home-screen-style web UI tiling **every active share** — tap a tile to open that share. It generates a random password (printed once) and refreshes itself as shares come and go; add it to your phone's home screen and you have a one-tap index of everything you're serving.

## Static websites over Funnel (`--site`)

`--site` (or `--web`) serves a folder as a **live website** instead of a file browser, behaving the way a modern static host does. Expiry defaults to **never** since sites are long-term.

```sh
tshare --site ~/blog                 # serve the folder as a website
tshare --root ~/blog                 # …at https://<host>.ts.net/ — /absolute paths just work
tshare --site ~/blog/index.html      # a lone .html uses its folder as root
tshare --s-name blog --site ~/blog    # stable path: https://<host>.ts.net/blog/
tshare --site -p hunter2 ~/blog      # password-gated site
tshare --site --allow-upload ~/app   # site whose pages can ALSO POST files to __upload
tshare -w ~/blog                     # not sure which options? three steps in the terminal: platform, type, options
```

What a request gets:

| Request | Served |
|---|---|
| `/docs/` | `docs/index.html` (or a browsable listing if there's none) |
| `/docs` | a `301` to `docs/`, so relative links inside that page resolve |
| `/about` | `about.html` when there's no `about` — clean URLs |
| `/app/settings` from a browser | `index.html`: a single-page app's client-side route survives a reload or a shared deep link |
| `/missing.js`, or a `fetch()` | a plain `404` — never an HTML page in place of an asset |

Ship a `404.html` and it's used for every miss instead, which turns the single-page-app fallback off (the [Cloudflare Pages](https://developers.cloudflare.com/pages/configuration/serving-pages/) convention). Text assets are **gzipped** when the browser accepts it (skipped for range requests and tiny files), and every file carries `Last-Modified`/`ETag` for `304` revalidation. Scripts run: there's no sandbox and no forced download.

**Absolute paths: `--root`.** A share normally lives under its secret `/<token>/` path, so a page that links `/style.css` or calls `fetch('/api')` escapes the share and 404s — relative paths (`style.css`) are fine. `--root` publishes at the root of your node, `https://<host>.ts.net/`, so a site or app works exactly as written, with no base-path setting. That trade is deliberate: a root URL isn't secret, so it's for things meant to be public — add `-p` to gate it. Only one share can hold the root (rooms and Kuma use it too, and tshare refuses rather than clobber). A folder or `.html` given with `--root` implies `--site`, and it works the same for apps: `tshare host --root ~/myapp`, `tshare run --root -- npm start`, `tshare -s --root http://localhost:5173`. Under `--local` it serves `http://<lan-ip>:<port>/` without a token; otherwise a root share is reachable only through Tailscale, never token-less on the LAN.

`--site --allow-upload` keeps the pages running as a live site *and* enables the `__upload` endpoint (uploads land in the site root). That lets an in-page app use the share as its own tiny data channel — e.g. the Giga games' [GIGA-NET/1-L automatic multiplayer links](../GigaSnake/WEBRTC-MULTIPLAYER.md), where WebRTC offer/answer files ride the share instead of being copy-pasted.

`-g` / `--gamelink <game.html>` goes one step further and makes game hosting a **single command**: it implies `--site --allow-upload`, pre-mints a GIGA-NET/1-L session id, prints a 🎮 **join** link (also copied to your clipboard, and the QR if enabled) and a 🎮 **host** link, then auto-opens the host link here (`--no-open` prints it instead) — the page starts hosting by itself via its `#gnhost` fragment, and the other player just clicks the join link. `--quiet` prints only the join link; `--json` adds `game_join`/`game_host`. One session per link: re-run for a rematch.

**LAN or internet.** `-g` follows the share's scope. Default (Tailscale Funnel) makes the join link a public HTTPS URL *and* lets the game connect across the internet: tshare serves the ICE config at a token-gated `__ice` endpoint (default public STUN, plus any `--turn`/`--turn-user`/`--turn-pass` you pass for symmetric-NAT relay), and the game page fetches it. `-l -g` keeps everything on the LAN — `__ice` returns `[]`, so no public STUN is contacted and nothing leaves your network. Either way the offer/answer never touch a game server; only the two browsers exchange them via the share.

## Folders run on copyparty

Single-folder browse / upload / inbox shares are handed to [copyparty](https://github.com/9001/copyparty) when it's installed — you get resumable + dedup uploads, thumbnails, a media gallery, search, and WebDAV — **reverse-proxied behind tshare**, so the secret token, password, expiry, byte-cap, access log and probe alerts still apply. copyparty binds to loopback only and runs anonymous; tshare is the gate.

```sh
pip install copyparty            # then folders "just work"
tshare ~/Designs                 # browse via copyparty behind your secret link
tshare --allow-upload ~/proj     # collaborative (read+write)
tshare --full ~/proj             # full copyparty rights (read/write/move/delete)
tshare -u                        # write-only drop-box inbox
tshare -u --full                 # uploads folder with full rights (browse + manage)
tshare -u --ro                   # share the uploads folder read-only
tshare --no-copyparty ~/Designs  # force the built-in native folder server
tshare --copyparty-bin ./copyparty-sfx.py ~/x   # explicit binary / sfx
```

**Up sooner.** copyparty takes most of a second to start, and the link doesn't wait for it: a visitor who is quicker than that is held until it is up, and if it can't start, tshare's own folder pages answer. (With `--copyparty` you asked for it by name: the share waits for it, and fails without it.) `-z` (a folder as one zip) is made by tshare itself and starts no copyparty at all. A share stopped while it is still starting (Ctrl-C, `tshare rm`) stops its copyparty too, and leaves no record or mount behind.

tshare's built-in folder server (listing, gallery lightbox, zip-all, native upload + at-rest `--encrypt`) remains as an automatic fallback when copyparty isn't present, and still handles multi-path shares and single files. Native video keeps improving: the player now auto-loads sibling **subtitles** (`movie.srt`/`movie.en.vtt`, `.srt`→WebVTT on the fly) and a **poster** image, on top of the iOS-friendly streaming/seek and `--transcode`/`--hevc`.

## Power features

Change a running foreground share by just **typing options** at it — `-p secret`, `-e 2d`, `-x`, `-n 5`, `--no-password`, `info`, `help`, or `stop` — no second terminal needed (the same words as `tshare set`, which still works from elsewhere).

```sh
tshare --require-identity report.pdf     # funnel link, but tailnet logins only (blocks anon public)
tshare --max-bytes 2G big.iso            # stop after ~2 GB served (1.5× hard ceiling for in-flight)
tshare -u --encrypt                      # inbox that encrypts uploads at rest; prints a key
tshare decrypt -p pass received.txt.enc  # ...decrypt them later
tshare --transcode --hevc clip.mkv       # hardware H.265/HEVC MP4 (VideoToolbox/NVENC), streamable
tshare --265 clip.mkv                    # ^ shortcut: hardware HEVC to a temp file at constant quality
tshare --265 --cq 40 clip.mkv            # tune quality (default CQ 50; see scale note below)
tshare --heif --strip-exif ~/Photos      # HEIC→JPEG for browsers, EXIF stripped; folder gets a lightbox
tshare --progressive - < <(yt-dlp -o - URL)   # serve while it downloads
tshare --live "https://twitch.tv/…"      # live stream, served as bytes arrive
tshare --fetch "https://host/file.bin"   # plain wget-style download, then share
tshare --watch ~/Drop                    # announce new files as they land
tshare --persist ~/site && tshare resume # survive a reboot
tshare -l --lan-https secret.pdf         # LAN-only HTTPS with a self-signed cert
```

`--265` picks the platform's hardware HEVC encoder (VideoToolbox on macOS, NVENC on Linux, libx265 as software fallback), encodes to a temp MP4 tagged `hvc1` so it plays/seeks on iOS, and serves that. Unlike `--transcode --hevc` (fixed ~6 Mbps), it targets a **constant quality** so the bitrate floats with content. Note `--cq` uses each encoder's native scale — on x265/NVENC a *lower* number is higher quality, on Apple VideoToolbox a *higher* number is higher quality — so the same `--cq 50` isn't identical across platforms.

Config & profiles: drop a `~/.config/tshare/config` (see `config.example`) to set defaults and named `--profile` presets. CLI flags always win; `--no-config` ignores it.

Optional org policy: an opt-in `[policy]` section in that same config file sets guard-rails applied at share-creation time — `require_password = true` refuses to start a share without `-p`, and `max_expires = 7d` caps any longer/`never` expiry down to the limit. There is no policy unless you add the section; CLI flags can't override it (that's the point). It's soft governance for a single-operator machine, not a multi-tenant control plane.

```ini
[policy]
require_password = true
max_expires      = 7d
```

Homebrew: once the tap is live, `brew tap logiota/tshare && brew install tshare` (the `Formula/tshare.rb` here is what the tap publishes). To build straight from this checkout without a tap: `brew install --build-from-source ./Formula/tshare.rb`.

## Common flags

Nice defaults (each individually disableable): the link is **copied to your clipboard** (`--no-copy`), a **terminal QR code** prints when `qrencode` is installed (`--no-qr`; `brew install qrencode`), **desktop notifications** fire for received uploads *and* for invalid/unauthorized access attempts with the caller's IP + attempted URL, throttled against scanners (`--no-notify`), every share **expires after 15 days** unless you pass `-e` (`-e never` = immortal, changeable later via `tshare set`), and Ctrl-C prints a download/upload summary.

| Flag | Effect |
|---|---|
| `-p, --password` | HTTP Basic password (or env `TSHARE_PASSWORD`) |
| `-e, --expires` | auto-stop: `30m`, `2h`, `1d`, `1w`, `never` (default: **15d**) |
| `--filename` | public name for stdin shares / rename a single-file share |
| `-n, --max` / `--once` | stop after N / 1 completed downloads |
| `-u, --upload [dir]` | inbox mode (default `./tshare-inbox`); write-only drop-box unless paired with `--full` / `--ro` |
| `-i, --blackhole` | write-only sink: uploads read + counted + notified, **bytes discarded** (nothing on disk) |
| `--allow-upload` | folder share also accepts uploads (also works with `--site`: pages run *and* `__upload` accepts POSTs — e.g. in-page signalling like GIGA-NET/1-L) |
| `--full` | full copyparty rights (`A` = read/write/move/delete/admin) on a folder or `-u` uploads folder |
| `--ro`, `--read-only` | force read-only access; with `-u`, browse the uploads folder without further uploads |
| `--max-rate` | throttle served bandwidth, e.g. `2M` = ~2 MB/s (default: off) |
| `--min-free` | refuse uploads when free disk space drops below this (default **32G**; `0` = off) |
| `--abuse-contact` | show a small-font takedown/abuse line on public share pages (email/URL auto-linked) |
| `-z, --zip` | folder served as one zip stream |
| `-t, --tailnet` | `tailscale serve` instead of funnel (private) |
| `-l, --local` | no tailscale; plain HTTP on LAN only |
| `--no-lan` | don't also expose on the LAN (funnel/serve over loopback only) |
| `-Y, --yt-dlp` | force the argument to be treated as a yt-dlp URL |
| `--yt-audio` / `--yt-format` / `--yt-args` / `--playlist` | yt-dlp controls |
| `-b, --bg` | background; manage via `ls [--json]` / `rm` |
| `--no-qr` / `--no-copy` / `--no-notify` | turn off a default nicety |
| `--open` | also open the link in your browser |
| `--quiet` / `--json` | URL-only / machine-readable output (QR/copy notes go to stderr) |
| `--inline` | view in browser instead of download |
| `--s-name` | vanity path instead of token (weaker secrecy) |
| `--s-len` | secret length, default 16 (~95 bits) |
| `--k-lock` / `--k-only` / `--k-trust` | only trusted passkeys get in / only these names / and print a trust link |
| `--r-send` / `--r-notify` / `--r-trust` | Reticulum: message the link / the alerts / swap addresses in person |
| `--max-upload` | per-request upload cap, default 5G |
| `--https-port` | funnel port 443/8443/10000 |
| `--port` | pin local backend port |
| `--tailscale-bin` | CLI path (also env `TAILSCALE`) |
| `-s, --server` | reverse-proxy a running local server |
| `--site` / `--web` | serve a folder as a live website |
| `-g, --gamelink` | one-command GIGA-NET/1-L game hosting (implies `--site --allow-upload`) |
| `--room` / `--call` / `--p2p` / `--hub` | video room · 1:1 call · ⚡ direct transfer · phone remote |
| `--rar` / `--rar-size` | split into RAR volumes first (default `1400M`) |
| `--stun` / `--turn` (+`-user`/`-pass`) | WebRTC ICE servers for `--p2p`/`--call`/`-g` |
| `--transcode` / `--hevc` / `--265` / `--cq` | video transcodes (see Power features) |
| `--heif` / `--strip-exif` | HEIC→JPEG for browsers / drop photo metadata |
| `--encrypt` | encrypt received uploads at rest (AES-256-GCM) |
| `--progressive` / `--live` / `--fetch` / `--watch` | serve-while-downloading · live streams · wget-style fetch · announce new files |
| `--max-bytes` | stop after ~this many served bytes (1.5× in-flight ceiling) |
| `--require-identity` | Funnel link, but tailnet logins only (anybody else gets no answer) |
| `--ban` | how long guessers are banned, default `24h`; `never` = off (`tshare ban`, `tshare unban`) |
| `--persist` | remembered by `tshare resume` / the LaunchAgent after a reboot |
| `--profile` / `--template` / `--no-config` | config-file presets on/off |
| `--lan-https` | self-signed HTTPS for `-l` LAN shares |

Full list with defaults: `tshare help all` (one section: `tshare help <topic>`).

## How the code fits together

`main.go` is tshare's core, and it builds and runs on its own: `go build main.go` gives a working tshare that shares a file or folder behind a secret link over Tailscale Funnel (`-t` tailnet-only, `-l` LAN only, `-p` password), with the same safety rules as the full engine: a secret path, nothing outside the shared folder reachable (symlinks included), dotfiles hidden, and served pages sandboxed. The core also holds what everything else builds on: the command registry, and share control, meaning the state every share publishes and the code to start, list, change and stop shares.

Every other file is a module that registers what it adds when it's built in. The full share engine (`share.go`, `http.go`, `config.go` and the files around them) replaces the core's small one, and the rest add commands and front ends. Those add-ons are optional, so you can leave any of them out:

| Leave out | Build with | You lose |
|---|---|---|
| the browser GUI | `-tags nogui` | `tshare gui` |
| the MCP server | `-tags nomcp` | `tshare mcp` |
| the terminal UI | `-tags notui` | `tshare tui`, `tshare -w` |
| Ollama sharing | `-tags noollama` | `tshare ollama`, `--ollama` |
| Syncthing invites | `-tags nosyncthing` | `tshare syncthing`, `--syncthing` |
| Reticulum | `-tags norns` | `tshare r`, `--r-send`, `--r-notify`, `--r-trust` |
| passkeys | `-tags nokeys` | `tshare k`, `--k-lock`, `--k-only`, `--k-trust` |
| peers | `-tags nopeer` | `tshare peer` |
| iPhone apps | `-tags noios` | `tshare ios`, `tshare computers add --iphone` |
| cleanup | `-tags nocleanup` | `tshare cleanup` |
| the login agent | `-tags noagent` | `tshare agent`, and `--persist` installing it for you |

Each is one file, with its tests in one beside it (Reticulum is two: `rns.go`, and the protocol in `rns_node.go`), and deleting it works too. Every combination builds and passes its tests, and the core alone passes its own.

## Testing

```sh
make test      # gofmt, go vet, unit tests with the race detector (seconds)
make check     # all of that, then end to end and the build matrix (about four minutes)
make bench     # what a visitor waits on, measured: a folder's listing, a small file
make interop   # Reticulum against the Python reference, both ways (pip install rns lxmf)
make mrns      # Reticulum against microReticulum's own interop programs (after make mrns-build MRNS_SRC=<a clone>)
make vectors   # remake the Reticulum test vectors from the reference
```

`make check` builds the real binary with the race detector and drives it the way people do: every kind of share over real HTTP, `--persist` surviving a simulated reboot, yt-dlp downloads, an app, a folder and a service on demand (put to sleep, then woken by a browser and by a script; behind a door by default, and not with `-d never`), strangers who get not one byte back and guessers who are banned (through a stand-in for Tailscale's proxy, with shares killed under it), Ollama, a Syncthing invite taken by three devices (with `tshare syncthing join`, and with `curl … | sh`), the GUI, the MCP server, the terminal UI in a real pseudo-terminal (mouse clicks, copying by emoji, stopping a share), a peer that keeps copies (the first machine shut down, killed, brought back, unpaired and panicked), two tshare installs on a loopback Reticulum link (a message, a file, remote `ls` and `stop`, a link and a download alert sent as messages, and an address swap by code), iPhone apps against a stand-in Xcode and a stand-in iPhone (renewed when due, signed again when the source is broken, waiting while Xcode is signed out, installed through the Tailscale detour, and taken over by a second Mac that was added with the one command), and passkeys with a software authenticator standing in for a phone (a trust link used up, sign-in in front of a file, an app and a server at the root, `--k-only`, `untrust`). Every test, unit or end to end, runs in a throwaway home folder with stand-ins for Tailscale, launchctl, notifications, the clipboard, yt-dlp and Syncthing, so it touches nothing on your machine (not your shares, your Funnel mounts, your login agent, your Syncthing or your `rnsd`) and needs no network; no test broadcasts on the LAN. A test checks that the stand-ins are the ones found. It ends by building every optional module left out, alone and together, plus Linux, plus `main.go` on its own. Any data race, panic or crash in any share's log fails the run.

Reticulum is held to the reference implementation three ways, and to microReticulum one. Unit tests reproduce vectors made by the Python reference byte for byte (keys, announces, packets, a Link handshake, interface access codes, LXMF messages and stamps), and fuzz every parser. Two tshare nodes run the whole stack against each other in memory, including a medium that drops 8% of packets. `make interop` runs tshare against the reference itself over UDP, in both directions: packets and proofs, a Link's whole life, requests, Resources (compressed too), and LXMF as a packet, over a Link and as a Resource with a file, with the reference demanding stamps and ratchets. `make mrns` puts tshare where the four native test programs of [microReticulum](https://github.com/attermann/microReticulum) expect their peer (a packet each way, a Link closed once from each end, a request, a Resource); all four pass. They need a clone and a C++ build, so they aren't part of `make check`, and they must be built with `make mrns-build`: built plainly, they announce to the whole local network.

## Plans

- [docs/wizard-plan.md](docs/wizard-plan.md) (built): the terminal UI's keys are the flags, so 100 of 106 options are four keys or fewer away; `tshare -w` is three steps, with a letter for every row of the first two.
- [docs/reticulum-plan.md](docs/reticulum-plan.md) (built, but for an RNode on USB and routing for others): tshare on a [Reticulum](https://reticulum.network) mesh for text messages, alerts and remote control off-grid.

## Security model

- The secret token (95+ bits, `crypto/rand`, constant-time compared) is the gate; add `-p` for a second factor. TLS is Tailscale's, terminated at your node. The LAN path is plain HTTP (token still required), so the token is visible to anyone sniffing your local network — fine for a home/office LAN, but use `-p` or `--no-lan` if that matters.
- Funnel/serve traffic is proxied in by the local tailscaled over loopback; only those loopback requests are trusted to arrive token-less (tailscaled already matched the mount). Any direct connection — every LAN peer, and everything in `--local` — must present the token in the path.
- `--k-lock` adds a passkey (WebAuthn) check after the token and password: the signature, the origin it was made for and the use counter are verified against public keys in `~/.tshare/passkeys.json`; sessions are HMAC-signed cookies (HttpOnly, SameSite=Lax, Secure over https) that end when the share restarts or the passkey is untrusted. A trust link is a one-time-by-default secret: treat it like a password until it's used.
- A Syncthing invite lets whoever has the link put their device on the folders it offers, and (without `--syncthing-solo`) makes this machine that device's introducer: treat the link like a password, and narrow it with `-n 1`, `-e` or `-p`. A device ID is checked by Syncthing itself before it is added, and tshare only adds — it never replaces a device or a folder Syncthing has.
- An invite made by `tshare computers add --iphone` also serves this computer's own `tshare` program, which the command runs on the other one; it is good for one computer and one hour. Computers added this way can put apps on your iPhone, so add only your own. None of them follows a path or a command another one wrote: the build commands stay on the Mac they are for.
- Path traversal blocked (clean + symlink-resolved confinement); dotfiles inside shared folders are never listed, served, or zipped; upload names sanitized, collisions auto-renamed, size-capped.
- `noindex` headers everywhere; access log shows every request live (404/401/410 and unanswered ones flagged with ⚠; under a valid link also raised as desktop notifications with IP + URL); `tailscale serve` requests show the tailnet identity.
- Requests without a valid link get no answer, and whoever keeps guessing is banned from every share here ([how, and what can't be hidden](#strangers-get-no-answer-and-guessers-are-banned)). The address a visitor is banned by is the one Tailscale reports, and only Tailscale's word is taken for it: a header sent by anybody else is ignored.
- A peer ([`tshare peer`](#peers-copies-on-another-machine-tshare-peer)) gets the files, links and passwords of the shares it copies, over a pinned TLS connection inside the tailnet. It follows only options tshare itself would have sent, refuses file lists that lead outside a copy's folder, and starts another machine's apps only after `tshare peer apps on`.
- Inline-viewed files are served with `Content-Security-Policy: sandbox` (no script execution), and SVG always downloads rather than rendering.
- Each share is its own process + funnel path mount (`/​<token>`), so shares coexist and revoke independently (`tshare rm` kills the process *and* removes the mount, even if the process already died).
- State in `~/.tshare/` (0700). Killed with SIGKILL? The funnel mount can linger pointing at a dead port — `tshare rm <id>` cleans it.

## How it works

`tshare` binds a loopback HTTP server, then runs
`tailscale funnel --bg --https=443 --set-path=/<token> http://127.0.0.1:<port>`
([CLI ref](https://tailscale.com/docs/reference/tailscale-cli/funnel)). Your link is `https://<magicdns-name>/<token>/…`. On exit it runs the same command with `off`. `-t` swaps `funnel` for `serve`.

Note: tailscaled strips the `/<token>` mount prefix before proxying, so requests reach the backend token-less. That's safe — they can only arrive through the secret mount, and the backend binds 127.0.0.1 (in funnel/serve mode the token is therefore not re-checked; local processes on your own machine can hit the loopback port). In `--local` mode the token is enforced strictly. Page links are absolute URLs so the UI works under either proxy behavior.
