# ss-rice

A screenshare scanner for Counter-Strike (CS:GO legacy and CS2) and Minecraft Java Edition that looks like a Linux rice. It checks a Windows PC for traces of cheats and writes a report. The sibling of [steam-rice](https://github.com/Plyxen/steam-rice) and [discord-rice](https://github.com/Plyxen/discord-rice), with the same wallpaper, font and greys.

![The report: findings, the last 24 hours as a chart, and what stands out](assets/report.png)

*Sample data, not a real scan.*

![The start page: the choice of game, what the scan reads, where the report goes, and the button to agree](assets/start.png)

## What it does

- **Only reads.** It changes no settings, deletes nothing and has no network code. The report stays on the PC until someone sends it.
- **One game at a time.** Pick Counter-Strike or Minecraft on the start page. Each has its own checks and cheat names, so a Counter-Strike scan says nothing about Minecraft mods, and the other way round.
- **Asks first.** The start page says what it reads, and nothing is read until the player agrees.
- **Quick.** One exe, nothing to install. A scan usually takes 5 to 30 seconds, with a progress bar.
- **Three levels.** *High* is a cheat's name or a technical sign almost only seen with cheats. *Medium* needs a human look. *Info* is context.
- **Clickable.** Click a bar of the last 24 hours, or drag over several, to see what ran, was deleted or was changed then. The left mouse button is enough, so it works over Parsec too.
- **Two files.** An HTML report that looks like the app, and a log with every step for when something goes wrong.

## Use

1. Download the zip from [Releases](https://github.com/Plyxen/ss-rice/releases/latest) and unpack it.
2. Start `ss-rice.exe`, pick the game and click **agree and scan as administrator**. Without administrator rights it skips deleted files, Prefetch and several other records.
3. When it says **done**, click **copy report** and paste it into the chat with Ctrl+V. That sends two files, the `.html` and the `.log`. **show files** opens their folder instead.

The exe is not signed, so Windows may warn about it. If it is blocked altogether, the folder `If ss-rice.exe is blocked` holds an older PowerShell version. It only knows Counter-Strike, is slower, flags more harmless files and has the old look.

The report holds personal data: account names, file names, programs used and when. Only send it to someone you trust, and don't post it in public.

## What it reads

- Running programs, and the memory of the game
- Which programs were started, and when. This includes records that go back weeks: Amcache, the record of app and network use (SRUM), and the list the AMD graphics driver keeps
- Deleted, renamed and changed files
- File and folder names, names of deleted files that a folder still holds, and the Recycle Bin
- Programs, DLLs and scripts in the user's folders, searched on the PC for cheat text, so a renamed cheat or injector still shows. Only matches go into the report
- Archives opened in WinRAR and 7-Zip, and programs the firewall asked about
- Opened folders, Explorer searches and typed commands
- Drivers, startup programs and Windows logs
- Websites looked up or visited, and downloads. The browser history is searched on the PC, and only cheat sites, cheat forums, cheat shops and cheat downloads go into the report
- Counter-Strike: Steam accounts used on the PC, and the game folder
- Minecraft: mods, texture packs (also a renamed x-ray pack), files the running game has open, game versions, game logs, and the names of the accounts in the launchers. Login tokens are never written down

Passwords and tokens in launch options and command lines are replaced with `(hidden)` in the report.

It also looks for tricks that hide a cheat: programs inside another file (NTFS data streams), DLLs Windows is told to load, blocked folders, wiped or blocked records, mods swapped during the game, Java agents, blocked websites of screenshare tools, memory editors used to wipe traces, programs started through WMI, and programs that do not end in `.exe`.

## What it can't see

- a renamed cheat that left no trace of having run
- a packed cheat whose memory holds no readable text
- a kernel cheat that reads the game without a handle
- hardware (DMA) cheats
- private browser windows, and history that was deleted

A clean report is not proof of a clean PC, and a finding is not a verdict. Look at the details and the dates before you accuse anyone.

Tested on Windows 11 only. The Minecraft checks are new: they were tested with about 900 ordinary mods and a harmless stand-in for a cheat client, not with a real one.

## Command line

| Option | |
| --- | --- |
| `-Game minecraft` | Which game to check: `cs` or `minecraft`. Default: the one that is running, else `cs`. |
| `-Hours 48` | How far back to look, 1 to 720. Default 24. |
| `-OutDir <folder>` | Where the report goes. Default: next to the exe. |
| `-Yes` | Skips the question. Only for a PC whose owner has already agreed. |
| `-NoWindow` | Scans without a window. Needs `-Yes`. |

## Build

You need [Rust](https://rustup.rs) with the MSVC tools and the Windows SDK. The only dependency is Microsoft's `windows-sys`.

```
cargo build --release
cargo test
```

## Contributing

False flags are the most useful thing to report. Open an issue with the one line from the report, and take out names and paths that are nobody's business. Please don't attach whole reports.

## Licence

GPL-3.0-or-later, see `LICENSE`. Fonts, logos and their licences are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Not affiliated with Valve, Arch Linux or any anti-cheat.
