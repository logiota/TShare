//go:build unix

package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"
)

func init() {
	register(func([]string) { fmt.Println("tshare v" + version) }, "version", "--version", "-v")
	register(cmdHelp, "help", "--help", "-h")
	helpFor = func(word string) { cmdHelp([]string{word}) }
}

// ---------------------------------------------------------------------------
// help, in pieces
//
// usageText below is the whole of it and stays the one place an option is
// explained (the wizard reads its rows from it). Nobody reads 390 lines to
// find one, so the default is a screen: the commonest commands and the topics.
// `tshare help <topic>` shows one section with a few examples, `tshare help
// <word>` every row that mentions the word, `tshare help all` everything.

const helpShort = `tshare v` + version + ` — a secret link to a file, a folder or an app, over Tailscale

  tshare report.pdf                  share a file or a folder (Ctrl-C stops it)
  tshare -e 2d -p hunter2 ~/Designs  …for two days, behind a password
  tshare -b big.iso                  …in the background
  tshare -u                          a link others upload to
  tshare -w                          any kind of share, in three steps
  tshare ls                          what is shared now
  tshare set [share] -e 1w           change a running share: by id, by name, or
  tshare rm [share]                  with no name when one is running · stop it
  tshare doctor                      check Tailscale and Funnel

`

// helpTopic is one section of usageText under the word that asks for it.
type helpTopic struct {
	name     string   // tshare help <name>
	heading  string   // what its section's heading in usageText starts with
	about    string   // a few words, for the list of topics
	also     []string // other words for it
	examples []string // "command   what it does": every one must parse (TestHelpExamplesAreRealCommands)
}

// In the order a share is made: what, how it is protected, where it reaches,
// what it prints, how it is kept.
var helpTopics = []helpTopic{
	{"commands", "USAGE", "every command", []string{"usage"}, []string{
		"tshare report.pdf            a file: a public secret link",
		"tshare ls                    what is shared now",
		"tshare rm report.pdf         stop it, by name or id",
	}},
	{"modes", "MODES", "inbox, hub, rooms, calls, ollama, syncthing", []string{"mode", "kinds"}, []string{
		"tshare -u ~/Inbox            a link others upload to",
		"tshare --hub                 a two-way remote: upload, grab URLs, browse",
		"tshare --call                the link is a 1:1 video call",
		"tshare -t plan.md            only your tailnet can open it",
	}},
	{"folders", "FOLDER ENGINE", "copyparty, zips, read-only, uploads", []string{"folder", "copyparty"}, []string{
		"tshare ~/Photos              a folder to browse",
		"tshare -z ~/Photos           the folder as one zip",
		"tshare --allow-upload ~/proj   a folder visitors can add to",
	}},
	{"media", "MEDIA", "video, audio and images in the browser", nil, []string{
		"tshare film.mp4              a page that plays it, and a download link",
		"tshare --inline scan.pdf     shown in the browser instead of downloaded",
	}},
	{"transforms", "MEDIA TRANSFORMS", "transcoding and conversion (ffmpeg)", []string{"transcode", "ffmpeg"}, []string{
		"tshare --transcode clip.mkv   re-encoded so that every browser plays it",
	}},
	{"yt-dlp", "YT-DLP", "share what a video link points to", []string{"ytdlp", "video"}, []string{
		"tshare https://youtu.be/dQw4w9WgXcQ   download it, then share the file",
	}},
	{"downloads", "DOWNLOADS & STREAMS", "URLs, streams, stdin", []string{"streams", "stdin"}, []string{
		"tshare -                     share what is piped in",
	}},
	{"pipes", "PIPES", "share a command's output", []string{"pipe"}, []string{
		"pg_dump mydb | tshare --filename mydb.sql -   the dump, once it is done",
	}},
	{"apps", "WEBSITES & APPS", "websites and running servers", []string{"websites", "site", "server"}, []string{
		"tshare --site ~/blog         a static website",
		"tshare -s http://localhost:5173   a server that is already running",
	}},
	{"hosting", "ONE-STOP HOSTING", "start a server and share it", []string{"run", "host"}, []string{
		"tshare host ~/myapp          work out the stack in a folder and run it",
		"tshare run -- npm start      any server: its port is found by itself",
	}},
	{"on-demand", "ON DEMAND", "servers that sleep until the link is opened", []string{"ondemand", "demand"}, []string{
		"tshare run -d -- npm start   asleep until somebody opens the link",
		"tshare -d never ~/Photos     its server stays up, as it used to",
	}},
	{"protect", "SECURITY FLAGS", "passwords, expiry, download limits", []string{"security", "limits"}, []string{
		"tshare -p hunter2 -e 24h ~/Designs   a password, and gone in a day",
		"tshare --once secrets.env    the link dies after one download",
		"tshare -n 5 -e 1w big.iso    five downloads, a week at most",
		"tshare ban                   who was banned for guessing",
	}},
	{"trust", "TRUST", "passkeys and trusted devices", []string{"passkeys", "keys"}, []string{
		"tshare --k-trust             make a device trusted: a link that makes a passkey",
		"tshare --k-lock ~/Private    only trusted passkeys get in",
	}},
	{"network", "NETWORK & REACH", "the LAN, tailnet-only, ports", []string{"reach", "lan"}, []string{
		"tshare -l notes.txt          this network only, no Tailscale",
		"tshare --no-lan notes.txt    over Funnel only, not also on the LAN",
	}},
	{"peer", "PEER", "copies on another machine, for when this one is off", []string{"peers", "second", "redundancy", "sync", "failover"}, []string{
		"tshare peer add              pair another machine: prints what to run there",
		"tshare peer                  what it has, and what it can't have",
	}},
	{"computers", "COMPUTERS", "your other computers, and adding one", []string{"computer", "control"}, []string{
		"tshare computers             what each of them does for the others",
		"tshare computers add ~/Notes   one command for another computer: it syncs this folder",
	}},
	{"ios", "IPHONE APPS", "apps you built, kept signed on your iPhone", []string{"iphone", "xcode"}, []string{
		"tshare ios add ~/dev/MyApp   build it, install it, and renew it from now on",
		"tshare ios renew             build and install all of them now",
		"tshare computers add --iphone   another Mac that takes over when this one can't",
	}},
	{"output", "OUTPUT & LIFECYCLE", "background, persist, QR, clipboard, JSON", []string{"lifecycle", "background"}, []string{
		"tshare -b big.iso            in the background: tshare ls, set, rm",
		"tshare --persist ~/Public    comes back, same link, after a reboot",
		"tshare --quiet a.txt | pbcopy   the link and nothing else",
	}},
	{"examples", "EXAMPLES", "twenty commands to start from", nil, nil},
}

type helpSection struct{ heading, body string }

// helpSections cuts usageText at its headings: a line of capitals at the margin.
func helpSections() []helpSection {
	var out []helpSection
	for _, line := range strings.Split(usageText, "\n") {
		if line != "" && line[0] >= 'A' && line[0] <= 'Z' && line == strings.ToUpper(line[:1])+line[1:] && isHeading(line) {
			out = append(out, helpSection{heading: line})
			continue
		}
		if len(out) > 0 {
			out[len(out)-1].body += line + "\n"
		}
	}
	for i := range out {
		out[i].body = strings.TrimRight(out[i].body, "\n") + "\n"
	}
	return out
}

// isHeading: the words before any "(" are all capitals.
func isHeading(line string) bool {
	name, _, _ := strings.Cut(line, "(")
	return strings.TrimSpace(name) != "" && name == strings.ToUpper(name)
}

func (t helpTopic) section() (helpSection, bool) {
	for _, s := range helpSections() {
		if strings.HasPrefix(s.heading, t.heading) && (len(s.heading) == len(t.heading) || s.heading[len(t.heading)] == ' ') {
			return s, true
		}
	}
	return helpSection{}, false
}

// topicFor is the topic a word asks for: its name, another word for it, or
// the start of exactly one name.
func topicFor(word string) (helpTopic, bool) {
	word = strings.ToLower(word)
	var starts []helpTopic
	for _, t := range helpTopics {
		if t.name == word {
			return t, true
		}
		for _, a := range t.also {
			if a == word {
				return t, true
			}
		}
		if len(word) >= 3 && strings.HasPrefix(t.name, word) {
			starts = append(starts, t)
		}
	}
	if len(starts) == 1 {
		return starts[0], true
	}
	return helpTopic{}, false
}

// topicList names the topics in a few lines, or with what each is about.
func topicList(about bool) string {
	var b strings.Builder
	if about {
		for _, t := range helpTopics {
			fmt.Fprintf(&b, "  tshare help %-11s %s\n", t.name, t.about)
		}
		b.WriteString("  tshare help all         everything\n")
		b.WriteString("  tshare help <word>      every option that mentions the word: tshare help zip\n")
		return b.String()
	}
	b.WriteString("  More: tshare help <topic>\n   ")
	width := 3
	for i, t := range helpTopics {
		if width+len(t.name)+3 > 78 {
			b.WriteString("\n   ")
			width = 3
		}
		b.WriteString(" " + t.name)
		if i < len(helpTopics)-1 {
			b.WriteString(" ·")
		}
		width += len(t.name) + 3
	}
	b.WriteString(" · all\n  or any word: tshare help zip · what each topic is: tshare help topics\n")
	return b.String()
}

// helpSearch is every row of the help that mentions word, under its heading.
// A row is a line and the lines that continue it (indented to the
// explanation column).
func helpSearch(word string) string {
	word = strings.ToLower(word)
	var b strings.Builder
	for _, s := range helpSections() {
		if strings.HasPrefix(s.heading, "EXAMPLES") {
			continue
		}
		var rows []string
		for _, line := range strings.Split(strings.TrimRight(s.body, "\n"), "\n") {
			indent := len(line) - len(strings.TrimLeft(line, " "))
			if indent >= 20 && len(rows) > 0 && strings.TrimSpace(line) != "" {
				rows[len(rows)-1] += "\n" + line
			} else {
				rows = append(rows, line)
			}
		}
		first := true
		for _, row := range rows {
			if strings.TrimSpace(row) == "" || !strings.Contains(strings.ToLower(row), word) {
				continue
			}
			if first {
				fmt.Fprintf(&b, "%s\n", s.heading)
				first = false
			}
			b.WriteString(row + "\n")
		}
		if !first {
			b.WriteString("\n")
		}
	}
	return b.String()
}

func cmdHelp(args []string) {
	if len(args) == 0 {
		fmt.Print(helpShort + topicList(false))
		return
	}
	word := strings.TrimLeft(strings.Join(args, " "), "-")
	switch word {
	case "all", "everything":
		fmt.Print(usageText)
		return
	case "topics", "topic":
		fmt.Print(topicList(true))
		return
	}
	if t, ok := topicFor(strings.ReplaceAll(word, " ", "-")); ok {
		if s, ok := t.section(); ok {
			fmt.Printf("%s\n%s", s.heading, s.body)
			if len(t.examples) > 0 {
				fmt.Printf("\nFOR EXAMPLE\n  %s\n", strings.Join(t.examples, "\n  "))
			}
			return
		}
	}
	if found := helpSearch(word); found != "" {
		fmt.Print(found)
		return
	}
	fmt.Printf("nothing in the help mentions %q.\n\n%s", word, topicList(true))
}

// overview is what `tshare` alone prints: what is shared now, then the short help.
func overview() {
	if recs := liveShares(); len(recs) > 0 {
		fmt.Printf("  %d shared now (tshare ls):\n%s\n\n", len(recs), shareLines(recs))
	}
	fmt.Print(helpShort + topicList(false))
}

// ---------------------------------------------------------------------------
// what was probably meant

// nearest is the one word among words that got was probably meant to be: a
// letter or two away (one, for a short word), or the only word got begins.
func nearest(got string, words []string) string {
	if all := nearestAll(got, words); len(all) == 1 {
		return all[0]
	}
	return ""
}

// nearestAll is every word that close, when several are equally so.
func nearestAll(got string, words []string) []string {
	got = strings.ToLower(got)
	limit := 2
	if len(got) <= 4 {
		limit = 1
	}
	bestD := limit + 1
	var best, starts []string
	for _, w := range words {
		if len(got) >= 2 && strings.HasPrefix(w, got) {
			starts = append(starts, w)
		}
		switch d := editDistance(got, strings.ToLower(w)); {
		case d < bestD:
			best, bestD = []string{w}, d
		case d == bestD && d <= limit:
			best = append(best, w)
		}
	}
	if len(best) > 0 {
		return best
	}
	return starts
}

// editDistance counts the letters to add, drop, change or swap with their
// neighbour to make a into b.
func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev2 := make([]int, len(rb)+1)
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				cur[j] = min(cur[j], prev2[j-2]+1)
			}
		}
		prev2, prev, cur = prev, cur, prev2
	}
	return prev[len(rb)]
}

// dashes writes an option the way it is typed: -e, --expires.
func dashes(name string) string {
	if len(name) == 1 {
		return "-" + name
	}
	return "--" + name
}

// commandNames is tshare's commands as words (not the ones spelled as flags).
func commandNames() []string {
	var out []string
	for name := range commands {
		if !strings.HasPrefix(name, "-") && !strings.HasPrefix(name, "_") {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// flagNames is every option of a share, as words.
func flagNames() []string {
	set := flag.NewFlagSet("names", flag.ContinueOnError)
	registerFlags(set, defaultConfig())
	var out []string
	set.VisitAll(func(f *flag.Flag) {
		if !strings.HasPrefix(f.Name, "__") {
			out = append(out, f.Name)
		}
	})
	return out
}

// flagError puts what the flag package says about a bad argument into a line
// of ours: which option, the one that was probably meant, where to look. It
// used to be one line followed by the whole help, which scrolled it away.
func flagError(err error) error {
	msg := err.Error()
	if name, ok := strings.CutPrefix(msg, "flag provided but not defined: -"); ok {
		if near := nearest(name, flagNames()); near != "" {
			return fmt.Errorf("there is no option %s — did you mean %s? (tshare help %s)", dashes(name), dashes(near), near)
		}
		return fmt.Errorf("there is no option %s (tshare help <word> finds one)", dashes(name))
	}
	if name, ok := strings.CutPrefix(msg, "flag needs an argument: -"); ok {
		if len(name) == 1 {
			return fmt.Errorf("-%s needs a value", name)
		}
		return fmt.Errorf("--%s needs a value (tshare help %s)", name, name)
	}
	return errors.New(msg)
}

// notThere says that a path given to share doesn't exist — and, when it reads
// like one of tshare's commands, which one was probably meant.
func notThere(p string, err error) error {
	if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s: %w", p, err)
	}
	msg := fmt.Sprintf("there is no file or folder called %q here", p)
	if !strings.ContainsAny(p, "/.") {
		// ls and list are one command: equally near is no tie between them
		if near := nearestAll(p, commandNames()); len(near) > 0 {
			same := true
			for _, n := range near {
				same = same && canonical[n] == canonical[near[0]]
			}
			if same {
				cmd := near[0]
				for _, n := range near {
					if n == canonical[n] { // the name it is listed under
						cmd = n
					}
				}
				msg += " — did you mean: tshare " + cmd + "?"
			}
		}
	}
	return errors.New(msg)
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
                                      the type of share, its options — space is next.
                                      P there is your computers, and adding one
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
  tshare set [share] [-p pw] [--no-password] [-e dur] [-x [dur]] [-n N]
                                      change a RUNNING share. A share is named by its id,
                                      by what it shares (report.pdf) or by the start of
                                      either, and needs no name when only one is running
  tshare extend [share] [dur]         push out expiry (no dur = DOUBLE the time left)
  tshare info [share]                 live stats for a running share
  tshare ls [--json]                  list active shares
  tshare rm [share]... | --all        stop share(s), remove funnel mount. A name that
                                      fits several shares stops none: it lists them
  tshare panic                        kill ALL shares NOW & wipe every token/state
  tshare cleanup [-n]                 clear what dead shares left: Tailscale mounts pointing
                                      at nothing, stale records, orphaned downloads (-n: preview)
  tshare ban [-e dur] [addr|range]... who gets no answer from any share here: the list, or
                                      more for it (203.0.113.7, 203.0.113.0/24)
  tshare unban <addr|range>... --all  let them in again (--all: everybody)
  tshare peer [add | join <code>]     another machine of your tailnet keeps copies of what
                                      you share, at its own address (tshare help peer)
  tshare computers [add]              your computers and what each does for the others;
                                      add: one command to run on another one
                                      (tshare help computers)
  tshare ios [add <project>]          keep the iPhone apps you build signed and installed,
                                      also through Tailscale (tshare help ios)
  tshare template save/ls/rm          manage reusable flag presets (templates)
  tshare resume                       restart shares saved with --persist
  tshare decrypt [-p pw] <f.enc>...   decrypt files received by an --encrypt inbox
  tshare doctor                       check tailscale / funnel / tools
  tshare help [topic | word | all]    a section of this (tshare help trust), every option
                                      that mentions a word (tshare help zip), or all of it;
                                      tshare alone, and tshare help, show the short one
  tshare completion zsh|bash|fish     Tab completion: commands, options, and the shares
                                      that are running after rm, set, extend and info
  tshare version                      print version

  While a foreground share runs you can TYPE the same changes at it, e.g.
  "-p secret", "-e 2d", "-x" (double expiry), "-n 5", "--no-password", "info", "stop".

PEER
  A peer is another machine of your tailnet that keeps copies of what is shared
  here and serves them at its own address, behind the same secret path: a link
  that still works while this machine sleeps or is offline. Give people both
  links, since a Funnel address belongs to one machine and can't move by itself.
  tshare peer                         how the copies are doing, and why one isn't there
  tshare peer add                     here: prints the command to run on the other machine
                                      (its code is good once, for ten minutes)
  tshare peer join <code>             there: keep copies of what the first machine shares
  tshare peer copy <share>            copy an app's folder, or more than 20 GB, too
  tshare peer skip <share>            leave this one out
  tshare peer apps on|off             there: start the first machine's apps while it is away.
                                      That runs its commands on this machine (default: off)
  tshare peer resume                  there: serve copies again after a tshare panic
  tshare peer remove [name]           no more copies; the ones there are deleted
  Files, folders and websites are up on both, and changes follow within seconds.
  An app runs on one of the two at a time; what it writes on the peer is put
  aside in ~/.tshare/peer/changed when the first is back. Not copied: inboxes and
  anything else that takes uploads, links with a download limit, passkey locks,
  servers shared with -s, rooms, calls. Bans count on both.

COMPUTERS
  tshare computers                    each of your computers, whether it is in touch, what
                                      it does for the others, and what is left to do there
  tshare computers add [--iphone] [folder…]
                                      prints one command to run on the other computer. It is
                                      good once, for an hour, and there is nothing to accept
                                      on either side. --iphone: it helps to keep your
                                      iPhone's apps signed; a folder: Syncthing syncs it
  tshare computers --json             the same list for scripts
  Computers are added by a Syncthing invite, so Syncthing has to run on both. With
  --iphone the command also puts tshare there if it is missing, which works when
  both have the same system and chip.
  The same on a screen of its own: tshare -w, then P.

IPHONE APPS (macOS, with Xcode)
  An app you build yourself stops opening after 7 days with a free Apple ID, and
  after a year with a paid one. tshare signs and installs it again three days
  before that, from its source as it is then.
  tshare ios                          which apps, until when they open, and what is wrong
  tshare ios add <project> [--scheme name] [--phone name] [--team id]
                                      build and install it now, and renew it from now on
  tshare ios record <App.app> <UDID> <script>
                                      the last line of an install script of your own: that
                                      script builds it from then on (run with BUILD_ONLY=1)
  tshare ios renew [app]…             build and install now, without waiting for the date
  tshare ios remove <app>             don't renew it any more; it stays on the iPhone
  tshare ios bridge [iPhone] [-- cmd…]
                                      Xcode's tools reach an iPhone that is elsewhere, over
                                      Tailscale, while this (or the command) runs
  tshare ios phone [iPhone] <name>    which device of your tailnet the iPhone is
  It takes Xcode signed in to your Apple ID, and the iPhone paired with this Mac by
  cable once, with Developer Mode on. If the source doesn't build, the version you
  have gets a new signature. If something is in the way (Xcode signed out, the
  iPhone locked or off), it says so and goes on trying. More than one Mac: tshare
  computers add --iphone, and whichever can does it.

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
      --ban <dur>         ban whoever keeps guessing: after five wrong links,
                          passwords or passkeys in ten minutes, no share here
                          answers them for this long (default 24h; never: off).
                          The list, and bans by hand: tshare ban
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
                          sign room join links with this key (for a MiroTalk
                          changed to take sealed links; default: the JWT_KEY in
                          its .env, or a key of this machine's own)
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
  held instead, and only see a slow first reply. So is a browser, where the
  start takes under a second.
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
                          download is somebody. So is a visitor to another
                          share's -s to that server: it wakes it, too.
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

// Tab completion: `tshare completion zsh|bash|fish` prints a few lines for the
// shell, and those ask this binary what fits (`tshare __complete <words…>`).
// So what Tab offers is never a second list to keep: the commands are the
// registered ones, the options the real flags, and after rm, set, extend and
// info it is the shares that are running now, by id and by name.

func init() {
	register(cmdCompletion, "completion")
	register(cmdComplete, "__complete")
}

// completeFiles, as the first line of an answer, asks the shell to offer file
// names as well.
const completeFiles = ":files"

// shareCommands take a share as their first argument.
var shareCommands = map[string]bool{"rm": true, "stop": true, "revoke": true, "set": true, "extend": true, "-x": true, "info": true}

// subcommands of the commands that have a few fixed ones.
var subcommands = map[string][]string{
	"completion": {"zsh", "bash", "fish"},
	"template":   {"save", "ls", "rm"},
	"agent":      {"install", "uninstall", "status"},
	"service":    {"install", "uninstall", "status"},
	"room":       {"install", "status"},
	"kuma":       {"install", "status"},
	"syncthing":  {"join"},
	"peer":       {"add", "join", "copy", "skip", "apps", "resume", "remove"},
	"computers":  {"add"},
	"ios":        {"add", "record", "renew", "remove", "bridge", "phone"},
}

// completions is what fits where the cursor is: words are the arguments typed
// so far, the last of them the one being typed (empty when it is a new one).
func completions(words []string) []string {
	if len(words) == 0 {
		words = []string{""}
	}
	cur, first := words[len(words)-1], words[0]
	var out []string
	add := func(cands ...string) {
		for _, c := range cands {
			if strings.HasPrefix(c, cur) {
				out = append(out, c)
			}
		}
	}
	flags := func() {
		for _, name := range flagNames() {
			add(dashes(name))
		}
	}
	switch {
	case len(words) == 1 && strings.HasPrefix(cur, "-"):
		flags()
	case len(words) == 1: // a command, or something to share
		out = append(out, completeFiles)
		for _, name := range commandNames() {
			if name == canonical[name] { // one name per command: ls, not also list
				add(name)
			}
		}
	case shareCommands[first]:
		if strings.HasPrefix(cur, "-") {
			switch first {
			case "set":
				add("-p", "--password", "--no-password", "-e", "--expires", "-x", "--extend", "-n", "--max")
			case "rm", "stop", "revoke":
				add("--all")
			}
			break
		}
		recs := liveShares()
		if first == "rm" || first == "stop" || first == "revoke" {
			recs = loadStates() // a dead share can be cleared away too
		}
		given := map[string]bool{}
		for _, w := range words[1 : len(words)-1] {
			for _, r := range matchShares(recs, w) {
				given[r.ID] = true
			}
		}
		titles := map[string]int{}
		for _, r := range recs {
			titles[strings.ToLower(r.Title)]++
		}
		for _, r := range recs {
			if given[r.ID] {
				continue
			}
			// its name where that says which share it is, and always its id
			if r.Title != "" && titles[strings.ToLower(r.Title)] == 1 && strings.HasPrefix(strings.ToLower(r.Title), strings.ToLower(cur)) {
				out = append(out, r.Title)
			}
			add(r.ID)
		}
	case first == "help":
		for _, t := range helpTopics {
			add(t.name)
		}
		add("all", "topics")
	case first == "unban":
		for _, b := range loadBans() {
			add(rangeText(b.Range))
		}
		add("--all")
	case first == "peer" && len(words) == 3 && (words[1] == "copy" || words[1] == "skip"):
		for _, r := range liveShares() {
			add(r.ID)
		}
	case first == "peer" && len(words) == 3 && words[1] == "apps":
		add("on", "off")
	case subcommands[first] != nil && len(words) == 2:
		add(subcommands[first]...)
		if first == "syncthing" {
			out = append([]string{completeFiles}, out...)
		}
	case strings.HasPrefix(cur, "-"):
		flags()
	default:
		out = append(out, completeFiles)
	}
	return out
}

func cmdComplete(args []string) {
	bash := len(args) > 0 && args[0] == "--bash"
	if bash {
		args = args[1:]
	}
	for _, c := range completions(args) {
		if bash && c != completeFiles { // bash inserts a word as it is: a space in a name needs its backslash
			c = bashQuote(c)
		}
		fmt.Println(c)
	}
}

func bashQuote(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune(" \t\\'\"`$&|;<>()*?[]{}!#~", r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func cmdCompletion(args []string) {
	shells := make([]string, 0, len(completionScripts))
	for name := range completionScripts {
		shells = append(shells, name)
	}
	sort.Strings(shells)
	if len(args) != 1 || completionScripts[args[0]] == "" {
		fmt.Fprintf(os.Stderr, `usage: tshare completion %s

Tab then completes commands, options, and — after rm, set, extend and info —
the shares that are running, by id or by name. To turn it on, add to your
shell's start-up file:

  zsh    source <(tshare completion zsh)        in ~/.zshrc, after compinit
  bash   source <(tshare completion bash)       in ~/.bashrc
  fish   tshare completion fish | source        in ~/.config/fish/config.fish
`, strings.Join(shells, "|"))
		os.Exit(2)
	}
	fmt.Print(completionScripts[args[0]])
}

var completionScripts = map[string]string{
	"zsh": `#compdef tshare
# tshare completion for zsh: source <(tshare completion zsh), after compinit
_tshare() {
  local -a out
  out=("${(@f)$(tshare __complete "${(@)words[2,CURRENT]}" 2>/dev/null)}")
  if [[ "${out[1]}" == ":files" ]]; then
    out=("${(@)out[2,-1]}")
    _files
  fi
  out=(${out:#})
  (( ${#out} )) && compadd -- "${out[@]}"
  return 0
}
if [[ "${funcstack[1]}" == "_tshare" ]]; then
  _tshare "$@"
else
  compdef _tshare tshare
fi
`,
	// Old bash (3.2, as macOS ships) joins "${words[@]:1}" into one word while
	// IFS has no space in it, so nothing here changes IFS around an expansion.
	"bash": `# tshare completion for bash: source <(tshare completion bash)
_tshare() {
  local cur="${COMP_WORDS[COMP_CWORD]}" line
  local -a words out
  words=("${COMP_WORDS[@]:1:COMP_CWORD}")
  COMPREPLY=()
  while IFS= read -r line; do
    out+=("$line")
  done < <(tshare __complete --bash "${words[@]}" 2>/dev/null)
  if [[ "${out[0]}" == ":files" ]]; then
    out=("${out[@]:1}")
    while IFS= read -r line; do
      COMPREPLY+=("$line")
    done < <(compgen -f -- "$cur")
    compopt -o filenames 2>/dev/null
  fi
  COMPREPLY+=(${out[@]+"${out[@]}"})
}
complete -F _tshare tshare
`,
	"fish": `# tshare completion for fish: tshare completion fish | source
function __tshare_complete
    set -l words (commandline -opc)
    set -l cur (commandline -ct)
    set -l out (tshare __complete $words[2..-1] "$cur" 2>/dev/null)
    if test (count $out) -gt 0; and test "$out[1]" = ":files"
        set -e out[1]
        __fish_complete_path "$cur"
    end
    test (count $out) -gt 0; and printf '%s\n' $out
end
complete -c tshare -f -a '(__tshare_complete)'
`,
}
