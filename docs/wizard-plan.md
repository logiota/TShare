# The wizard in the terminal UI

**Status: built.** This was the plan; the numbers below are the measured ones, and `wizard_test.go` holds the code to them.

Goal: build any share from `tshare tui` in as few keystrokes or clicks as the terminal allows, with every option reachable, and with keys that are the command-line flags you already know.

## The idea in one line

**The key for an option is its flag.** `-p` on the command line is `p` in the wizard. `--persist` is `-pe`. What you learn in one place works in the other, and the command the wizard is building is always on screen.

**And there is no cursor.** Nothing is moved onto and then pressed: everything on the screen has a key of its own, shown beside it. Flags are lowercase letters, and so are the rows of the first two steps of `tshare -w` (section 8); what is neither is a capital, a digit or a sign (section 4).

## What was wrong before

`tshare tui` (and `tshare -w`, which opened it with the option list expanded; `w` did the same inside it — today they open the three steps of section 8) listed all 98 options it offers and built the command live. Two things cost keystrokes:

- **Options are reached by moving.** To tick `--persist` by keyboard you arrow to it or filter for it. Ticking the fifth option in a section is five keys of travel.
- **The hotkeys fight the flags.** Today `s` shares, `p` prints, `c` copies, `e` edits the target, `a` and `d` toggle the agent and dashboard, `q` quits, and `x` resets every option without asking. On the command line those same letters mean `--server`, `--password`, `--copy`, `--expires`, `--yt-audio`, `--qr`. Nothing transfers, and two single keys (`x`, `q`) throw work away.

## The design

### 1. One-letter flags are one key

tshare has 15 one-letter flags; 14 are on the screen (`-b` is how the screen starts shares, so it isn't an option there). Each becomes that key, exactly:

| Key | Flag | Key | Flag | Key | Flag |
|---|---|---|---|---|---|
| `p` | `--password` | `t` | `--tailnet` | `z` | `--zip` |
| `e` | `--expires` | `l` | `--local` | `s` | `--server` |
| `n` | `--max` | `u` | `--upload` | `g` | `--gamelink` |
| `b` | `--bg` | `i` | `--blackhole` | `a` | `--yt-audio` |
| `q` | `--qr` | `c` | `--copy` | `Y` | `--yt-dlp` |

A switch flips. A flag with a value asks for it on the line above the keys; pressing its key again later edits it, and emptying it turns the flag off.

### 2. Every other flag is `-` and a few letters

Press `-` and type letters of the flag's name. Letters match the start of the name's words, so `--copyparty-bin` is `-cb` and `--ollama-max-tokens` is `-ot`. The flag is taken **the moment the letters fit only one**, with no ⏎; ⏎ takes the one at the top of the list (an exact name first, then the shortest). A one-letter flag typed here means what it does on the command line: `-i` is `--blackhole`, not `--inline`. The list narrows as you type and shows each flag's explanation, so nothing needs memorising.

Measured against the 106 options on the screen:

| Keys, including the `-` | Options |
|---|---|
| 1 (the one-letter flags) | 15 |
| 2–3 | 63 |
| 4 | 22 |
| 5 or more | 6 |

That's an average of 3.0 keys and 100 of 106 options in four keys or fewer. The slow ones are flags whose whole name begins another flag's (`--root`/`--room`, `--copyparty`, `--no-copyparty`). Eight of the four-key ones end in ⏎ (`-la⏎` for `--lan`, `-ol⏎` for `--ollama`): the letters put them at the top of the list. Each row on screen shows its keys, `?` lists them all, and `tshare -w | cat` prints them beside each option.

A new flag can make older ones slower, and the test pins these numbers so that's a decision. The first Reticulum flags were one: `--notify-rns` shared `-nr` with `--no-repl` and `--rns-to` shared `-rn` with `--room-name`, and each pushed an older flag from three keys to four. They are now `--r-notify` and `--r-send`, with keys of their own (below), and `--no-repl` is back to `-nr`.

### 2a. `r` and `k` are kinds, and start their flags

Three things can let someone into a share, and each has a letter that its flags start with: `s` the secret link (`--s-name`, `--s-len`), `r` a Reticulum address (`--r-send`, `--r-notify`, `--r-trust`), `k` a passkey (`--k-lock`, `--k-only`, `--k-trust`, `--k-name`). Neither `-r` nor `-k` is a flag, so those two letters are free: press `r` or `k` and the kind's flags are listed, each with its next letter, the first letter of the rest of its name.

| Keys | Flag | Keys | Flag |
|---|---|---|---|
| `k` `t` | `--k-trust` | `r` `t` | `--r-trust` |
| `k` `l` | `--k-lock` | `r` `s` | `--r-send` |
| `k` `o` | `--k-only` | `r` `n` | `--r-notify` |
| `k` `n` | `--k-name` | | |

Two keys, no `-`, and the same second letter means the same thing in both kinds (`t` is trust). `s` is already `--server`, so the secret link's two flags stay with the finder: `-sn`, `-sl`. `k` used to move a cursor up; there is no cursor now (section 4).

This is close to the floor. One keystroke can address about 60 keys' worth of choices and there are 98 options, so some must take two; names have to stay recognisable, so codes like `-7` are out.

### 3. Values without typing them

- **Presets.** Pressing a value flag's key again steps through its common values: `e` `e` is `--expires 1d` (1h → 1d → 1w → 30d → never → off). Digits typed right after start a value of your own. `-n`, `--max-rate` and `--ollama-max-tokens` have presets too. With the mouse, expiry's presets are chips: one click, and a second click clears it.
- **Generated passwords.** `p` then ⏎ on an empty field (or the **[generate]** chip) mints a strong password, four groups of four, and copies link and password together when the share starts.
- **Target.** Given on the command line (`tshare tui ~/blog`), dropped onto the window, or typed with Tab completing paths. Zero keys in the first two cases.

### 4. No cursor: everything else has its own key too

The first build had a cursor as well: Tab and the arrows moved a highlight, Space pressed what it was on. It was the slow path the flag keys were built to replace, it cost the letters `j` and `k`, and without a mouse it was the only way to reach the header switches and a share's buttons. It is gone. What isn't a flag has a key of its own, shown beside it on the screen, and never a lowercase letter that is a flag:

| Key | What it does |
|---|---|
| Space | On the shares screen, type the target (Tab completes paths). In the three steps (section 8): the next step. |
| ⌫ | In the three steps: the step before |
| a letter | In steps 1 and 2: the row that shows it (section 8) |
| ⏎ | Share (start it in the background) |
| `!` | Run in this terminal instead of the background (what `--p2p` needs) |
| `$` | Edit the command line: type or paste a whole command |
| `C` | Copy the command |
| `H` | Website mode on or off, when the target is a folder (`tshare host`) |
| `1`–`9` | On the shares screen: copy the link of share 1–9. Press again for its next link (LAN, download, join). |
| `1`–`9`, then `o` `q` `x` | Open that share, show its QR code, stop it (asks first). `o` and `q` are `--open` and `--qr`, for a share that's already running. |
| `D` | The dashboard on or off |
| `0` | Copy the dashboard's link; again, its password |
| `A` | Restore shares after a reboot (the login agent) on or off |
| `M` | Copy who sent the newest mesh message; again, the one before |
| `w` | The three steps of a new share, or back to the shares (`tshare -w` starts at the steps) |
| `P` | Your computers, and back (section 9) |
| `/` | Filter the option list (step 3) |
| ↑ ↓ PgUp PgDn Home End | Scroll. Nothing is selected. |
| `?` | Help |
| Esc | Leave a field, clear the filter, then quit. Asks first if a share is half built. Ctrl-C quits at once. |

`o`, `q` and `x` belong to a share only as the very next key after its digit; after anything else `q` is `--qr` again. No single key resets or quits, and the two that start or stop something on the machine (`A`, `D`) take Shift. Tab and ← → say there is no cursor instead of doing nothing.

### 5. The command line is also an input

The `$ tshare …` line at the bottom is editable. Paste or type a whole command and the boxes tick themselves, using the real flag parser. This already works for arguments given at launch (`tshare tui -p x ~/blog` opens with `-p` ticked); the plan extends it to the line itself. It is the last step of "as similar to the args as possible": the args are literally accepted.

### 6. One click for everything by mouse

Every option is a checkbox, every preset a chip, Share a button. This is in place today and stays.

### 7. No row spent on nothing, nothing said at length

The first build had a rule under the header, blank rows between its parts, and six rows under the list: a rule, two rows explaining whatever was last touched, the command, a status line and a legend. Each option's row carried its whole `--help` text, cut off with an ellipsis at the window's edge. On a 24-row terminal that left a dozen rows for 98 options.

- **One header row**, then the shares, then `NEW SHARE` and its target on one row. No blank rows anywhere.
- **Three rows under the list**: a rule (it carries the scroll position and, since section 8, the three buttons), the command, and one line that is whatever was just typed or done. Before anything has happened, that line is the legend. *Since section 10 there is a fourth, between the rule and the command, whenever there is a share to describe: what ⏎ will do, in words.*
- **An option is one line**: its key, its box and flag, and the first clause of its `--help` row. The rows of `tshare help` are written so that clause says what the flag does in at most 42 characters, which is what is left beside the longest key and flag at 80 columns; the particulars follow it there, and only there. Turning a flag on says the same few words on the last line.
- **Nothing twice.** The favourites are on the shares screen and the full list is in the steps (section 8), not one above the other.
- `tshare -w | cat` prints the same lines, with no blank ones.

`catalog_test.go` fails a `--help` row whose first clause is missing, too long or stops mid-sentence; `tui_test.go` checks at 80 columns that no option row is cut and no row is blank.

### 8. Three steps, and space is next

One screen held everything: the shares, the target, and 98 options in the order of `--help`. Nothing on it said what kind of thing was being built, and the choices that shape a share most — whether the whole internet can open it, whether it is a file or an app — sat among `--max-rate` and `--no-qr`, three or four keys deep.

`tshare -w` (and `w` on the shares screen) is now three steps, a screen each:

1. **Platform**: where the link works, and who gets in. How far it reaches is one of three (the internet, the tailnet, this network only), with the LAN beside either; then the Reticulum rows and the passkey rows, which go with any of them.
2. **Type of share**: what is behind the link. One of fifteen: files, a website, a server, an app (`tshare run -- <cmd>`, which the builder could not write before), a download, an inbox, a hub, a room, a call, Ollama; and blackhole, game, Kuma, the dashboard and a Syncthing invite by their flags.
3. **Options**: every flag that is not a row of step 1 or 2, as before: a line each, the flag as its key.

- **Space is next, ⌫ is back.** Before leaving step 2, Space asks once for what the type cannot do without; Esc and Space again goes on without it. After step 3 there is only sharing left, and Space says so. ⏎ shares from any step. Arrows still only scroll.
- **A letter for every row of steps 1 and 2.** Shown in front of the row. *Changed from the first build, which numbered them `1` to `0`:* digits had nothing to do with what a row is, and the rest of the screen is keyed by flags. A row that is a one-letter flag has that letter, so the key means what it means on the command line: `t` tailnet, `l` LAN only, `s` server, `u` inbox, and `i` and `g` among the rarer types. The mesh and the passkeys are their flags' two keys, as everywhere: `r` `s`, `r` `n`, `r` `t`, `k` `l`, `k` `o`, `k` `t`. The rest have a letter of their own: `i` internet and `a` the LAN as well in step 1; `f` files, `b` website, `a` app, `d` download, `h` hub, `m` room, `c` call, `o` ollama in step 2. A row's letter wins in its own step (`d` is download in step 2 and `-d` in step 3); a letter that is no row of the step is still its flag, so `p` is `-p` anywhere. No row is `w`, `r` or `k`. Digits do nothing in the steps, except right after a value's key, where they type a value. A test holds the letters to these rules.
- **The bar on top is the whole share at a glance.** The three steps, which one this is (`▶`, with `✓` behind it and `○` ahead), and under each what it holds so far: `🔒 tailnet 🏠 📡`, `🚀 npm start`, `-p •••••• -e 1d`. A type that is still missing what it is of shows as `files: which?`.
- **Each step draws what it adds up to.** Step 1 ends in a picture: a line from `you` for every way in, and whom it lets through. Step 2 ends in what the share is of and what that turned out to be (`a folder · 12 things in it · static`), or that it is not there.
- **The command has a row of its own** in every step and on the shares screen; the three buttons moved up into the rule above it.
- **Nothing is on two steps.** Step 3 leaves out the flags that are rows of steps 1 and 2; a filter (`/`) still looks through all of them.

The type of share is not a new setting: it is read off the command (`catalog.go`: `shareTypes`, `kind`, `setKind`, `aim`), so a command typed into `$` or passed to `tshare -w` sets the steps, and picking a type clears the flags that say another. `steps_test.go` walks the steps by their keys; `tui_test.go` presses every widget of all four screens by the key shown beside it.

## What it costs to share, in keys

After the target is set, counting every key:

| Share | Before (keyboard) | Now | Mouse |
|---|---|---|---|
| Defaults | 1 (`s`) | 1 (⏎) | 1 |
| Password (generated) + 1 day | about 14 | 5 (`p` ⏎ `e` `e` ⏎) | 4 |
| Website at the root, tailnet only, survives reboots | about 12, with a filter | 10 (`-root` `t` `-pe` ⏎) | 4 |
| Ollama, two models, 50k-token budget | about 40 | 14 + the values (`-ol⏎` `-om⏎`small,big⏎ `-ot`50000⏎ ⏎) | 6 + the values |

### 9. The other route: your computers

`P` opens a screen that isn't about a share: every computer of yours that some part of tshare knows (Syncthing devices, peers, Macs that sign the iPhone's apps), one line each, what it does for the others under it, and in ⚠ what is left to do there. The news that matters comes first ("Demo opens until Thu 31 Dec 12:43: Xcode is signed out").

`a` adds one, in three steps that look and work like the three of a share: **what it is for** (letters tick rows, Space is next), **one command there** (shown in full, already copied, with what it will do and how long it is good for), and **it joins** (found, in touch, and what is still to do there, each line ticked as it happens). Leaving a step ends nothing: `a` comes back to it, and only `x` ends the invite. `u` updates the iPhone's apps and shows each step as it is done.

A computer is added by a Syncthing invite, so this route adds no pairing of its own. The parts register what they know (`computers.go`: `computerSources`, `specialFolders`, `updateNow`); the screen names none of them, and leaving one out of the build leaves out its rows.

### 10. It is always obvious what is happening

- **⏎ in words.** `⏎ Shares report.pdf · for anyone with the link and the password · for 1d`. The command says it exactly, this line says it plainly, and both come from the same settings (`steps.go`: `plainly`).
- **Whatever takes time says what it is, and for how long already**: `⏳ making the command… 3s`. Whatever waits for somebody says for whom.
- **Every end says what comes next**: an error names the fix, a finished step names the next key.

## How it's built

1. **Shortcuts in the catalogue** (`catalog.go`: `abbreviates`, `finder`, `shortcuts`, and `groupShortcuts` for `r` and `k`). Computed from the real flag set like everything else there, so a new flag gets keys with no list to update.
2. **Key dispatch** (`tui.go`: `key`, `pressFlag`, `findKey`, `groupKey`, `screenKey`, `shareKey`). Letters go to flags, everything else to the keys in section 4, `-` to the finder. There is no focus to track: a widget is a place to click and a key to press.
3. **Presets and generated passwords** (`optPresets`, `stepPreset`, `genPassword`).
4. **Editable command line** (`applyCommand`, with `parseBuilder` and `shellWords`): the same parser that prefills from launch arguments, strict here, so a typo is reported rather than dropped. Values are kept as typed (`-e 1w`, not `168h0m0s`).
5. **Docs and the on-screen legend.** The last line starts as the legend; `?` lists every shortcut.
6. **Short descriptions** (`catalog.go`: `gist`, `option.short`; `tui.go`: `optCols`, `optName`). Nothing to keep in step: they are cut from the `--help` rows.

7. **The three steps** (`steps.go`: `platformRows`, `kindRows`, `buildStepper`, `reachPicture`, `next`; `catalog.go`: `shareTypes`). The rows of step 1 are flags and the three reaches; the rows of step 2 are the types, most of them a flag.
8. **Your computers** (`tui_computers.go`; the list itself is `computers.go`, which `tshare computers` prints too). What it asks and starts goes through `compSeams`, so its tests need no other computer.

`wizard_test.go` checks that typing every option's shortcut on a fresh screen takes exactly that option and nothing else, pins the totals above (so a new flag that makes others slower is noticed), and runs each row of the cost table with its key budget. `tui_test.go` presses every widget of a full screen by its key, so one added without a key fails. The end-to-end test drives the same keys in a real terminal.

## What changes for someone used to the old keys

`s` (share) is now ⏎, and `q` (quit) is Esc. The first press of `s` or `q` in a session says so ("s is --server here, as on the command line; it used to share") and does nothing else; the second takes the flag. `e` (type the target) is now `--expires`: press Space, or ⏎ with no target. `r` (run here) is `!`, and `r` now starts the Reticulum flags. Tab, the arrows and `j`/`k` no longer move a cursor, and Space no longer ticks: every box has its key. `c` (copy the command) is `C`, `a` and `d` (the agent and the dashboard) are `A` and `D`, and `x` (reset) is gone: editing the command line to just `tshare` resets everything.

## Not in this plan

- Subcommands that aren't shares (`ls`, `rm`, `doctor`, `cleanup`): the screen already shows shares with their own buttons.
- A second screen or a step-by-step flow. One screen, one command line.
