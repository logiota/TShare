# Plan: the wizard in the terminal UI

**Status: a plan. Nothing in it is built yet.**

Goal: build any share from `tshare tui` in as few keystrokes or clicks as the terminal allows, with every option reachable, and with keys that are the command-line flags you already know.

## The idea in one line

**The key for an option is its flag.** `-p` on the command line is `p` in the wizard. `--persist` is `-pe`. What you learn in one place works in the other, and the command the wizard is building is always on screen.

## What's wrong today

`tshare tui` (and `--webwiz`, which opens it with the option list expanded) lists all 94 options and builds the command live. Two things cost keystrokes:

- **Options are reached by moving.** To tick `--persist` by keyboard you arrow to it or filter for it. Ticking the fifth option in a section is five keys of travel.
- **The hotkeys fight the flags.** Today `s` shares, `p` prints, `c` copies, `e` edits the target, `a` and `d` toggle the agent and dashboard, `q` quits, and `x` resets every option without asking. On the command line those same letters mean `--server`, `--password`, `--copy`, `--expires`, `--yt-audio`, `--qr`. Nothing transfers, and two single keys (`x`, `q`) throw work away.

## The design

### 1. One-letter flags are one key

tshare has 15 one-letter flags. Each becomes that key, exactly:

| Key | Flag | Key | Flag | Key | Flag |
|---|---|---|---|---|---|
| `p` | `--password` | `t` | `--tailnet` | `z` | `--zip` |
| `e` | `--expires` | `l` | `--local` | `s` | `--server` |
| `n` | `--max` | `u` | `--upload` | `g` | `--gamelink` |
| `b` | `--bg` | `i` | `--blackhole` | `a` | `--yt-audio` |
| `q` | `--qr` | `c` | `--copy` | `Y` | `--yt-dlp` |

A switch flips. A flag with a value puts the cursor in it.

### 2. Every other flag is `-` and a few letters

Press `-` and type letters of the flag's name. Letters match the start of the name's words, so `--copyparty-bin` is `-cb` and `--ollama-max-tokens` is `-ot`. The flag is taken **the moment the letters fit only one**, with no ⏎. The list narrows as you type and shows each flag's explanation, so nothing needs memorising.

Measured against today's 94 options:

| Keys, including the `-` | Options |
|---|---|
| 1 (the one-letter flags) | 15 |
| 2–3 | 54 |
| 4 | 14 |
| 5 or more | 11 |

That's an average of 3.2 keys and 83 of 94 options in four keys or fewer. The slow ones are mostly flags whose whole name begins another flag's (`--ollama`, `--copyparty`, `--no-copy`): for those you type the name and press ⏎. Each row on screen shows its shortest keys, so you can read them off.

This is close to the floor. One keystroke can address about 60 keys' worth of choices and there are 94 options, so some must take two; names have to stay recognisable, so codes like `-7` are out.

### 3. Values without typing them

- **Presets.** Pressing a value flag's key again steps through its common values: `e` `e` is `--expires 1d` (1h → 1d → 1w → 30d → never). Typing any character starts a custom value instead. With the mouse the presets are chips: one click.
- **Generated passwords.** `p` then ⏎ on an empty field mints a strong password and copies link and password together when the share starts.
- **Target.** Given on the command line (`tshare tui ~/blog`), dropped onto the window, or typed with Tab completing paths. Zero keys in the first two cases.

### 4. Actions never share a key with a flag

| Key | Action |
|---|---|
| ⏎ | Share (start it in the background) |
| `1`–`9` | Copy the link of share 1–9. Press again for its next link (LAN, download, join). |
| Tab, arrows, Space | Move and tick, as now |
| `/` | Filter the option list |
| `?` | Help |
| Esc | Leave a field, clear the filter, then quit. Asks first if a share is half built. |
| `!` | Run in this terminal instead of the background (what `--p2p` needs) |

The dashboard and the login agent stay as header switches, reached by click or Tab. No letter resets or quits.

### 5. The command line is also an input

The `$ tshare …` line at the bottom is editable. Paste or type a whole command and the boxes tick themselves, using the real flag parser. This already works for arguments given at launch (`tshare tui -p x ~/blog` opens with `-p` ticked); the plan extends it to the line itself. It is the last step of "as similar to the args as possible": the args are literally accepted.

### 6. One click for everything by mouse

Every option is a checkbox, every preset a chip, Share a button. This is in place today and stays.

## What it costs to share, in keys

After the target is set, counting every key:

| Share | Today (keyboard) | Planned | Mouse, planned |
|---|---|---|---|
| Defaults | 1 (`s`) | 1 (⏎) | 1 |
| Password (generated) + 1 day | about 14 | 5 (`p` ⏎ `e` `e` ⏎) | 4 |
| Website at the root, tailnet only, survives reboots | about 12, with a filter | 10 (`-root` `t` `-pe` ⏎) | 4 |
| Ollama, two models, 50k-token budget | about 40 | `-ollama⏎` `-omo`…⏎ `-ot`50000⏎ ⏎ | 6 + typing |

## How it gets built

Each step ends with `make check` green.

1. **Shortcuts in the catalogue** (`catalog.go`). For each option: its key (the one-letter flag, if any) and its shortest word-start abbreviation, computed from the real flag set like everything else there. Test: every option has exactly one shortcut, no two collide, and the totals in the table above are pinned so a new flag that makes others slower is noticed.
2. **Key dispatch** (`tui.go`). Letters go to flags; actions move to the keys in section 4; `-` opens the finder with accept-on-unique. The unit tests already drive keys against a model terminal, so each row of the cost table becomes a test with a fixed key budget.
3. **Presets and generated passwords.** A small table of presets per option, beside the quick options in `tui.go`.
4. **Editable command line.** Parse with `newBuilder`, the same code that prefills from launch arguments.
5. **Docs and the on-screen legend.** The keys row shows the flags; `?` lists every shortcut.

Steps 1 and 2 are the wizard. Steps 3 and 4 are independent and can ship later.

## What changes for someone used to today's keys

`s` (share) becomes ⏎, and `q` (quit) becomes Esc. Both old keys will show a one-line hint for a release ("`s` is now `--server`; press ⏎ to share") before they take their new meaning silently.

## Not in this plan

- Subcommands that aren't shares (`ls`, `rm`, `doctor`, `cleanup`): the screen already shows shares with their own buttons.
- A second screen or a step-by-step flow. One screen, one command line.
