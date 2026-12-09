//go:build unix

package main

import "fmt"

func init() {
	register(func([]string) { fmt.Println("tshare v" + version) }, "version", "--version", "-v")
	register(func([]string) { fmt.Print(usageText) }, "help", "--help", "-h")
}

const version = "1.10.0"

const usageText = `tshare v` + version + ` — secret-link file sharing over Tailscale Funnel

USAGE
  tshare [flags] <path> [path...]     share file(s)/folder(s), print secret link
  tshare [flags] <video-url>          download via yt-dlp, then share the file
  tshare -s http://localhost:8000     reverse-proxy a running local server
  tshare -                            share stdin (pipe)
  tshare -u [dir]                     inbox: link where others UPLOAD to you
  tshare -i                           blackhole inbox: accept & count uploads, keep nothing
  tshare --hub [dir]                  homescreen-style 2-way remote: upload + grab URLs + browse
  tshare run [--port N] -- <cmd…>     launch any server (auto-detect its port) & expose it
  tshare run -d -- <cmd…>             …on demand: it sleeps until the link is opened, and
                                      the first visitor watches a loading bar while it starts
  tshare tui [path]                   terminal UI: every share (click an emoji to copy its
                                      link), and a new one started right there
  tshare -w [path]                    any share in three steps, a screen each: the platform,
                                      the type of share, its options — space is next
  tshare gui                          point-and-click in your browser: pick, tick, share, manage
  tshare mcp [--allow dir]            MCP server so AI agents can share and manage (see AI.md)
  tshare host [dir]                   auto-detect the stack in a folder & host it
                                      (package.json / a .js server / py / docker / php / static)
  tshare tmux                         list servers running in the shared 'tshare' tmux session
  tshare agent install                run 'tshare resume' at login (macOS LaunchAgent; brew-service-ready)
  tshare --rar --p2p big.mkv          split into 1.4 GB RAR volumes → per-part ⚡ P2P
  tshare --room [name]                video-room link (local MiroTalk, auto-started)
  tshare room install                 one-time: install MiroTalk locally from GitHub
  tshare dash                         iOS-home-screen webui of all your shares (auto-password)
  tshare ollama                       share your local Ollama: its API + a chat page, behind a link
  tshare syncthing [folder…]          an invite to this machine's Syncthing: one command on
                                      another device pairs the two and adds the folders
  tshare syncthing join <link> [dir]  take such an invite on this device
  tshare r [listen|send|put|peers]    Reticulum: text, alerts and small files over a mesh
                                      (LoRa through rnsd, UDP on the LAN) — tshare r help
  tshare r trust                      swap mesh addresses in person, by QR code: whoever
                                      sends the code back is trusted from then on
  tshare --k-trust [limit]            make a device trusted, and share nothing: a link (and
                                      QR code) that makes a passkey on whatever opens it,
                                      for --k-lock shares (also: tshare k trust)
  tshare kuma                         expose your Uptime Kuma monitor at the funnel root
  tshare kuma install                 one-time: install Uptime Kuma natively (git + npm)
  tshare --call                       the link IS a 1:1 video call (built-in WebRTC)
  tshare set <id> [-p pw] [-e dur] [-n N]   change options on a RUNNING share
  tshare extend <id> [dur]            push out expiry (no dur = DOUBLE the time left)
  tshare info <id>                    live stats for a running share
  tshare ls [--json]                  list active shares
  tshare rm <id>... | --all           stop share(s), remove funnel mount
  tshare panic                        kill ALL shares NOW & wipe every token/state
  tshare cleanup [-n]                 clear what dead shares left: Tailscale mounts pointing
                                      at nothing, stale records, orphaned downloads (-n: preview)
  tshare template save/ls/rm          manage reusable flag presets (templates)
  tshare resume                       restart shares saved with --persist
  tshare decrypt [-p pw] <f.enc>...   decrypt files received by an --encrypt inbox
  tshare doctor                       check tailscale / funnel / tools
  tshare version                      print version

  While a foreground share runs you can TYPE options to change it live, e.g.
  "-p secret", "-e 2d", "-x" (double expiry), "-n 5", "--no-password", "info", "stop".

MEDIA
  Images/video/audio play in the browser (streamable, seekable); every folder
  row also has a ⬇ direct-download link. Append ?dl=1 to any file URL to force
  download. --inline forces in-browser viewing for all types. Sibling subtitles
  (movie.srt / movie.en.vtt) and a poster image are auto-added to the player;
  .srt is converted to WebVTT on the fly.

YT-DLP (built in — pass any yt-dlp-supported URL)
  tshare "https://youtube.com/watch?v=…"     download → share an iOS-ready mp4
  tshare -a "https://…"                      audio only → share an mp3
  tshare --playlist "https://…/playlist…"    whole playlist → share as a folder
  tshare --yt-format "bv*+ba" "https://…"    pass a custom -f format to yt-dlp
  tshare --yt-args "--cookies c.txt" "https://…"   extra raw yt-dlp args
  Single-file: the link + QR print immediately; the download runs in the
  background and visitors get a self-refreshing "downloading… N%" page until the
  file is ready (playlists still publish only after the fetch finishes). Default
  picks an H.264/AAC MP4 (remuxed) so it streams + seeks on iOS. Needs yt-dlp on PATH.

PIPES (share the result of any command once it finishes)
  yt-dlp -o - "https://…" | tshare - --filename video.mp4
  tar czf - project/      | tshare - --filename project.tgz -e 2h
  The share starts when stdin hits EOF. Without --filename the type is sniffed
  (mp4/webm/mp3/png/… ) and named automatically.

SECURITY FLAGS
  -p, --password <pw>     require a password (HTTP Basic; curl -u :<pw>), or
                          set env TSHARE_PASSWORD
  -e, --expires <dur>     expire after a time: 30m, 2h, 1d, 1w, never
                          (default: 15d; changeable later via tshare set)
  -n, --max <N>           stop after N completed downloads
      --once              stop after one download (-n 1: burn after reading)
      --max-bytes <sz>    stop after ~this many bytes served (1.5× hard ceiling)
      --max-rate <sz>     throttle served bandwidth: 2M = ~2 MB/s (default: off)
      --min-free <sz>     refuse uploads when disk space is low: under this
                          much free (default 32G; 0=off)
      --require-identity  require a Tailscale login (funnel: blocks anonymous
                          public visitors)
      --encrypt           encrypt received uploads at rest (AES-256-GCM)
      --abuse-contact <s> show an abuse contact on public pages (a small-font
                          takedown line)
      --legal             show a copyright and removal notice (a minimal line in
                          the banner; opt-in: US law mandates no banner for a
                          personal self-hosted share — this is a courtesy
                          notice, not legal advice)

TRUST
  Who gets in. Three kinds, a letter each: s the secret link, r a Reticulum
  address, k a passkey. --r-trust and --k-trust make someone trusted in person,
  by a QR code. Each works on its own, and takes the same limit: 1x, 10m,
  "1d,5x" (uses, a time, both); left out, it is 1x,10m.
      --s-name <slug>     name the secret path yourself (instead of a random
                          token: weaker secrecy!)
      --s-len <n>         secret token length (default 16, ~95 bits)
      --r-send <who>      send the link over Reticulum: to an address or a
                          trusted name, with the password if there is one
      --r-notify <who>    send its alerts over Reticulum (files received,
                          downloads, wrong passwords) to an address or a
                          trusted name. The first goes at once, the rest a
                          minute apart: a radio link is slow.
      --r-trust [limit]   swap Reticulum addresses in person: yours as a QR code
                          with a six-digit code; whoever sends the code back is
                          trusted from then on. On its own that is all it does
                          (as tshare r trust); on a share, they get its link too.
      --k-lock            only trusted passkeys get in: visitors sign in with
                          theirs, then use the share as usual. Goes in front of
                          anything — a file, a site, an app (Jellyfin with -s,
                          a MiroTalk --room). Needs the https link.
      --k-only <names>    lock it to these trusted names only (alice,bob)
      --k-trust [limit]   make a device trusted: a link (and its QR code) that
                          makes a passkey on whatever opens it, trusted from
                          then on, on every locked share here. On its own that
                          is all it does (as tshare k trust); on a share, it
                          locks that share too.
      --k-name <name>     name the passkey that link makes (otherwise they
                          type one)

MODES
  -t, --tailnet           only your tailnet can open it (tailscale serve
                          instead of the public funnel)
  -u, --upload [dir]      an inbox others upload to (into dir, default
                          ./tshare-inbox). It is write-only, a drop-box: pair
                          with --full for full copyparty rights on that folder,
                          or --ro to share it read-only (browse/download, no
                          further uploads).
  -i, --blackhole         an inbox that keeps nothing: uploads are read,
                          counted & notified, but the bytes are discarded
                          (nothing hits disk). Best over the printed 'lan' URL
                          for a direct throughput test.
      --room [name]       a MiroTalk video room behind the link (a token-gated
                          landing page opens it; random room id if none
                          given). -p/-e gate who reaches the join button. With
                          no --mirotalk-url this uses YOUR LOCAL install: a
                          one-time "tshare room install", then tshare
                          auto-starts it, mounts it at the funnel root, and
                          stops it on exit. Media is WebRTC P2P; signaling
                          stays on your node.
      --mirotalk-url <u>  use a remote self-hosted MiroTalk instead
      --room-name <id>    the room's id (instead of a positional or random one)
      --mirotalk-dir <p>  where the local MiroTalk is installed
      --mirotalk-port <n> the port the local MiroTalk uses
      --mirotalk-jwt-key <k>
                          seal room join links as a signed JWT (must match
                          MiroTalk's jwt.key), so the room never sits in the URL
      --kuma              publish your Uptime Kuma monitor (at the funnel root;
                          same as: tshare kuma · one-time: tshare kuma install)
      --kuma-dir <p>      where Uptime Kuma is installed
      --kuma-port <n>     the port Uptime Kuma uses (7702)
      --dashboard         a home screen of all your shares: an iOS-style web UI
                          tiling them, on its own password-gated link (same
                          as: tshare dash)
      --ollama            share the Ollama on this machine: its API, plus a chat
                          page for browsers, behind the link (same as: tshare
                          ollama). The password doubles as the API key, so
                          OpenAI-style clients need only the link + /v1 and that
                          key. Ollama is started if it isn't running. Visitors
                          can ask questions; they can't change your models.
      --ollama-models <list>
                          only these models can be used or seen (comma-separated)
      --ollama-max-tokens <n>
                          stop after about n generated tokens
      --ollama-admin      let visitors change your models too (pull, create,
                          copy, delete)
      --ollama-url <u>    where Ollama listens (default: $OLLAMA_HOST, else
                          http://127.0.0.1:11434)
      --syncthing         an invite to this machine's Syncthing (same as: tshare
                          syncthing): the folders named, or every folder it has.
                          One command on another device — curl <link>join.sh |
                          sh, or tshare syncthing join <link> — adds this
                          machine and the folders there, and that device here.
                          No one clicks accept, and nothing that is there
                          already, on either side, is replaced. With --ro
                          devices that join only receive; -n limits how many.
      --syncthing-solo    devices that join pair with this one only (otherwise
                          it introduces them, so they sync with each other too)
      --syncthing-url <u> where Syncthing's API listens (default: read from its
                          own config.xml)
      --syncthing-key <k> its API key (default: read from its own config.xml)
      --call              the link is a 1:1 video call (built-in WebRTC, no
                          MiroTalk needed). Two participants, mute/cam/leave.
      --p2p               add ⚡ direct browser-to-browser transfer (WebRTC
                          DataChannel, for a file or a folder): bytes skip the
                          funnel relay entirely when STUN hole-punch succeeds
                          (most NATs, many CGNATs) — much faster for big files.
                          A local sender tab auto-opens (keep it open); the
                          normal HTTPS download stays as one-click fallback.
                          A folder share gives one ⚡ row per file (see --rar).
      --rar               share it as RAR volumes (the file or folder is split
                          first; needs rar on PATH). Chunking, not compression
                          (-m0). Pairs with --p2p so each part fits an iPhone's
                          ~1.5 GB in-memory receive.
      --rar-size <sz>     RAR volume size (default 1400M)
      --stun <urls>       ICE STUN servers (comma list; sane public defaults)
      --turn <url>        a TURN relay for when hole-punching fails
                          (+ --turn-user/--turn-pass): a guaranteed direct-ish
                          path
      --turn-user <s>     user name for that TURN relay
      --turn-pass <s>     password for that TURN relay
      --hub [dir]         a homescreen-style 2-way remote (dir default ./tshare-
                          hub): upload files to the host, paste a URL for the
                          host to GRAB (yt-dlp/site or direct file), browse/
                          download/delete the folder, shared note. Add-to-Home-
                          Screen (manifest + icon) makes it app-like on iOS.
                          Grabs of private/loopback addresses are refused (SSRF).
      --allow-upload      folder share also accepts uploads (collaboration)

FOLDER ENGINE
  Single-folder browse/upload/inbox shares are handled by copyparty (resumable
  uploads, dedup, thumbnails, WebDAV) when it's installed — reverse-proxied
  behind tshare's token/password/expiry/limits. Falls back to the native folder
  server automatically. Single files & media stay native (iOS player, transcode).
      --copyparty         force copyparty (error if missing)
      --no-copyparty      always use the native folder server
      --copyparty-bin <p> copyparty binary or copyparty-sfx.py (or env TSHARE_COPYPARTY)
      --copyparty-args    extra raw copyparty args
      --full              full copyparty rights (read/write/move/delete/admin)
                          on a folder share or -u uploads folder (perm A)
      --ro, --read-only   force read-only access (list + download). With -u:
                          share the uploads folder browse-only (no upload)
  -z, --zip               serve a folder as a single .zip download
      --watch             watch a folder share for new files (and announce each
                          as it lands)

WEBSITES & APPS
      --site, --web       serve a folder as a live website. Like a static host:
                          index.html routing, clean URLs (/about → about.html),
                          single-page-app routes (an unknown page gets
                          index.html — ship a 404.html for strict 404s), /dir →
                          /dir/ redirects, gzip and cache validators. Scripts
                          run (no sandbox); expiry defaults to never.
      --root              publish at the root of your node (https://<host>/)
                          instead of a secret /<token>/ path, so root-absolute
                          links (/style.css, fetch('/api')) work unmodified.
                          Public by design — add -p to gate it. One share per
                          node holds the root. A folder or .html implies --site;
                          also works for run/host/-s apps.
  -g, --gamelink          host a multiplayer game page in one shot (GIGA-NET/1-L):
                          implies --site --allow-upload, prints + copies a JOIN
                          link for the other player, and auto-opens the page here
                          in host mode — zero clicks (e.g. GigaSnakes). Over
                          funnel/tailnet the game hole-punches via STUN (add
                          --turn for symmetric NAT); -l keeps it LAN-only
  -s, --server            reverse-proxy a running server (its URL, over the
                          funnel; auto for localhost URLs). Rewrites Host,
                          passes WebSockets. Root-absolute asset paths need
                          --root.
      --tmux              run managed servers in a tmux session (run/host/room
                          become windows of one 'tshare' session, instead of
                          piped child processes; attach: tmux attach -t tshare;
                          list: tshare tmux)
      --dir <path>        working directory for 'tshare run' (else current dir)

ON DEMAND
  A server tshare starts runs only while its link is used: an app (run, host),
  copyparty behind a folder, a MiroTalk --room. It starts with the share, and
  is stopped after 90 minutes with nobody there: no RAM, no CPU. The link is
  tshare, which stays up and costs next to nothing. The next visitor wakes the
  server and watches a loading bar that runs as long as a start takes — timed
  at its first start, and corrected by every start since. Apps and scripts are
  held instead, and only see a slow first reply.
    tshare run --port 8096 -- jellyfin       Jellyfin, stopped after 90 idle minutes
    tshare run -d --port 8096 -- jellyfin    …and not started until somebody watches
    tshare -d 10m ~/Music                    copyparty, until the folder sat closed for 10m
    tshare -d never --room                   MiroTalk, up for as long as the share
    tshare -s http://localhost:8096 -d --d-start 'docker start jellyfin' \
           --d-stop 'docker stop jellyfin'   a server something else runs
  -d, --on-demand [idle]  sleep until the link is opened: a server that has
                          started here before isn't started until its first
                          visitor. It stops after this long with nobody there
                          (90m, as without -d). An open page, a stream or a
                          download is somebody.
                          -d never: it stays up for as long as the share
      --d-start <cmd>     the command that starts it (with -s): for a server
                          tshare doesn't run itself — a container, a service
      --d-stop <cmd>      the command that stops it again (with -s)

NETWORK & REACH
  -l, --local             LAN only, no tailscale: plain HTTP (testing/offline)
      --lan               also answer directly on the LAN — ON by default
      --lan-https         HTTPS on the LAN with a self-signed cert (with --local)
      --no-lan            don't also answer on the LAN: funnel/serve only
                          (by default a share is ALSO reachable directly on your
                          LAN via http://<lan-ip>:<port>/<token>, token-gated)

DOWNLOADS & STREAMS (URLs, yt-dlp, stdin)
  -Y, --yt-dlp            treat the argument as a yt-dlp URL (force it)
  -a, --yt-audio          audio only, through yt-dlp: a tagged M4A with cover art
      --yt-format <f>     yt-dlp's -f format selector
      --yt-args "<args>"  extra raw yt-dlp args (quoted)
      --playlist          download the whole playlist (yt-dlp → a folder share)
      --fetch             plain HTTP download (wget-style) instead of yt-dlp
      --progressive       serve while it downloads (stdin or URL)
      --live              a live stream: progressive, ends when the source does

ONE-STOP HOSTING (launch a local server and expose it over the funnel)
  tshare run [flags] -- <command…>   run any command that serves on a port; the
                          port is AUTO-DETECTED (or pin the upstream with --port),
                          then reverse-proxied. e.g.
                            tshare run -- npm start
                            tshare run --port 8000 -- python3 -m http.server 8000
                          share flags may also follow the command:
                            tshare run -- node app.js --tmux --s-name demo
  tshare host [dir]       detect the stack in a folder (package.json→node,
                          compose.yml→docker, app.py/manage.py→python, index.php→php,
                          index.html→static) and host it. Missing runtime? it
                          suggests the brew install — tshare bundles nothing.
  tshare agent install [-- args]   macOS LaunchAgent running 'tshare resume' at
                          login (or your own command). --print to just emit the
                          plist. Shaped for 'brew services start tshare' later.

MEDIA TRANSFORMS (need ffmpeg / sips / imagemagick on PATH)
      --transcode         re-encode video to a clean, streamable MP4
      --hevc              transcode to H.265/HEVC (hardware-accelerated)
      --265               hardware HEVC at constant quality (to a temp file;
                          implies --transcode --hevc; size floats to hit quality)
      --cq <n>            constant quality for --265 (default 50). Encoder-native
                          scale: x265/NVENC lower=better; Apple VideoToolbox higher=better
      --heif              convert HEIC/HEIF images to JPEG (for viewing)
      --strip-exif        remove EXIF/metadata from served JPEGs
      --no-gallery        no photo lightbox on image folders

OUTPUT & LIFECYCLE
  -b, --bg                run in background (manage with tshare ls / set / rm)
      --persist           survive a reboot: same link, port and expiry after a
                          restart. The first --persist share installs the login
                          agent that brings shares back (undo: tshare agent
                          uninstall)
      --profile <name>    use a profile: a [name] section of
                          ~/.config/tshare/config
      --template <name>   apply a saved template (== a profile; see: tshare template)
      --no-config         ignore the config file
      --inline            display in the browser, not as a download
  -w, --webwiz            build the share in three steps: the platform, the type
                          of share, its options (space is next), with the
                          command shown as it grows — then share it
      --no-repl           don't read typed option changes (at a foreground share)
      --filename <name>   public file name (stdin shares & single-file renames)
  -q, --qr                show the link as a QR code — ON by default when
                          qrencode is installed
  -c, --copy              copy the link to the clipboard — ON by default
      --no-qr             no QR code
      --no-copy           don't touch the clipboard
      --no-open           don't auto-open pages (--p2p sender tab: URL printed instead)
      --no-notify         no desktop notifications (uploads received;
                          invalid/unauthorized access attempts with IP + URL)
      --open              also open the link in your browser
      --quiet             print only the URL (also mutes QR auto-display)
      --json              print share metadata as JSON
      --max-upload <sz>   per-request upload limit: 500M, 2G (default 5G)
      --https-port <p>    funnel public port: 443, 8443, 10000 (default 443)
      --port <p>          pin the local backend port (default: auto)
      --tailscale-bin <p> path to the tailscale CLI (or env TAILSCALE)

EXAMPLES
  tshare report.pdf                      simplest: public secret link
  tshare -p hunter2 -e 24h ~/Designs     password + 24h expiry, browsable folder
  tshare --once secrets.env              link dies after first download
  tshare -z -e 1w ~/Photos/trip          one-week link to a zip of the folder
  tshare -u -e 2d                        2-day upload inbox (drop-box)
  tshare -u --full                       uploads folder with full copyparty rights
  tshare -u --ro                         share uploads folder read-only
  tshare --allow-upload -p s3cret ~/proj shared folder: browse + upload
  tshare --full ~/proj                   folder with full copyparty rights
  tshare --site ~/blog                   serve a static website over funnel
  tshare --root ~/blog                   …at https://<host>/ so /absolute paths work
  tshare host ~/myapp                    run a node/python/php app and publish it
  tshare syncthing ~/Notes               pair any device with one command, and sync a folder
  tshare -s http://localhost:5173        share your running dev server
  tshare run -d -- npm start             …or an app that only runs while it's used
  tshare "https://youtu.be/…"            yt-dlp download → iOS-ready mp4 link
  tshare -t plan.md                      tailnet-only (not public)
  tshare -b bigfile.iso                  background; later: tshare ls / set / rm
  tshare set a1b2c3 -p newpw -e never    change a running share's options
  tshare rm a1b2c3                       stop one; tshare rm --all stops all
`
