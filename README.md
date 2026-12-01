# DriveWarden

Index a Windows drive once, then search it instantly, see exactly where the
space went, find real duplicates, and commit a cleanup plan you reviewed first.

**Read-only until you explicitly run `apply`.**

Most disk cleaners do the looking and the deleting in one motion, which means
you find out what they considered redundant after it is gone. DriveWarden splits
those apart into separate verbs. The step that decides is `plan`, and it writes
a plain JSON file naming every path it would touch. You read that file. Then
`apply` executes it, and nothing else.

---

## Install

No install, no dependencies. PowerShell 5.1, which ships with Windows 10 and 11.

```powershell
git clone https://github.com/JalalD/DriveWarden.git
cd DriveWarden
```

If scripts are blocked on your machine (`Restricted` is the Windows default),
run it per-invocation rather than weakening the machine-wide policy:

```powershell
powershell -ExecutionPolicy Bypass -File .\DriveWarden.ps1 scan -Drive C:
```

Run elevated when scanning `C:`. Without it, `C:\Windows\Temp`, the Windows
Update cache and a few service-owned folders are simply invisible, and on most
machines that is several gigabytes you will not be told about.

---

## The seven verbs

| Verb | Writes? | What it does |
|---|---|---|
| `scan` | no | Walks the drive once, indexes and categorises every file, finds duplicate sets. Produces `index-<drive>.csv`, `scan-<drive>.json` and an HTML report. |
| `search` | no | Queries the index instantly. No re-walk. |
| `plan` | no | Turns duplicate sets into an explicit action list in `plan-<drive>.json`. |
| `apply` | **yes** | Executes a plan. The only verb that changes anything. |
| `restore` | yes | Puts back everything a quarantine apply moved. |
| `diff` | no | Compares the latest scan with the previous one: which categories, folders and big files grew, shrank, appeared or vanished. |
| `check` | no | The watchlist on its own, in seconds: GPU driver bugs, known space hogs, SSD health, and which processes write the most. Every `scan` runs it too. |

Everything lands in `%USERPROFILE%\DriveWarden\` unless you pass `-DataDir`.

---

## Usage

### Scan

```powershell
.\DriveWarden.ps1 scan -Drive D:
.\DriveWarden.ps1 scan -Drive C: -NoDuplicates     # categories only, much faster
.\DriveWarden.ps1 scan -Drive D: -DupeMinMB 50     # ignore small duplicates
```

A scan opens an HTML report when it finishes. Expect roughly four minutes per
500 GB for the walk, plus hashing time if duplicate detection is on.

### Search

The point of the index is that searching never re-walks the disk.

```powershell
.\DriveWarden.ps1 search -Name "*.psd" -MinMB 10
.\DriveWarden.ps1 search -Category "Games" -Top 30
.\DriveWarden.ps1 search -Ext iso -SortBy size
.\DriveWarden.ps1 search -Regex "\\node_modules\\" -MinMB 5
.\DriveWarden.ps1 search -OlderThanDays 365 -MinMB 100 -ExportCsv stale.csv
```

| Filter | Meaning |
|---|---|
| `-Name` | wildcard on the file name only |
| `-Regex` | regex against the full path |
| `-Category` | substring of a category name |
| `-Ext` | extension, with or without the dot |
| `-MinMB` / `-MaxMB` | size bounds |
| `-NewerThanDays` / `-OlderThanDays` | modified-time bounds |
| `-SortBy` | `size`, `name`, `date`, `path` |
| `-ExportCsv` | write the full result set to CSV |

### Plan, then apply

```powershell
.\DriveWarden.ps1 plan -Drive D: -Mode Quarantine
#   ... open %USERPROFILE%\DriveWarden\plan-D.json and read it ...
.\DriveWarden.ps1 apply -Drive D: -Execute
```

`apply` without `-Execute` is a dry run. It re-checks every path at action
time rather than trusting the plan: anything that has been protected, moved,
or whose size changed since the plan was written is skipped.

Steer which copy survives:

```powershell
.\DriveWarden.ps1 plan -Drive D: `
    -PreferKeep   "D:\\laragon\\" `
    -PreferRemove "D:\\Projects\\Company\\laragon\\"
```

Send whole folders to quarantine regardless of duplicate status:

```powershell
.\DriveWarden.ps1 plan -Drive D: -PurgePaths "D:\Old Stuff","D:\Downloads\installers"
```

### Restore

```powershell
.\DriveWarden.ps1 restore -Manifest "D:\_DriveWarden_Quarantine\20260920-130000\manifest.json" -Execute
```

### Diff: what changed since last time

Every `scan` keeps the scan it replaces in `DriveWarden\history\` (the last 12 per drive, small JSON only, never the big index). `diff` compares the current scan with the newest one there:

```powershell
.\DriveWarden.ps1 diff -Drive C:                        # vs the previous scan
.\DriveWarden.ps1 diff -Drive C: -MinMB 200 -Top 10     # only big moves
.\DriveWarden.ps1 diff -Drive C: -Against "$env:USERPROFILE\DriveWarden\history\scan-C-20260920-121445.json"
```

It reports:

- **Free space and total size**, before and after.
- **Categories** that grew or shrank.
- **Folders** that changed by `-MinMB` or more (default 50 MB), marked `NEW` / `GONE`. A parent folder that only grew because one child grew is hidden, so you see the folder that actually changed (`...\Microsoft\Copilot`, not `C:\Program Files (x86)`).
- **Large files** (200 MB+) that appeared, vanished or changed size, such as a page file or hibernation file that moved or grew.

It also compares the watchlist (below), so you see when a known space hog grows back.

This is how you catch things that come back without asking: an app reinstalled by an update, a cache growing back, a game patch.

Scans from 1.1.0 onwards store a folder roll-up five levels deep, so the folder view is exact. If either side is an older scan, `diff` falls back to each category's top folders and says it is in coarse mode. The result is also written to `diff-<drive>.json`.

### Check: the watchlist

```powershell
.\DriveWarden.ps1 check              # C:, takes a few seconds
.\DriveWarden.ps1 check -Drive D:
```

Some space and wear problems have a known cause, so DriveWarden looks for them directly on every `scan`, and on its own with `check`:

- **GPU driver bugs.** It reads your GPU driver versions and flags releases with publicly reported disk bugs. In Nov 2026, GeForce **621.14 / 621.24** were reported to make `NVDisplay.Container.exe` rewrite `nvlog.nvlgstg` nonstop at idle, up to about 30 GB/h of SSD writes. AMD Adrenalin **26.10.1 / 26.10.2** had a similar idle-write bug, fixed in 26.11.1 / 26.11.2. An Intel IGSDS log was reported to grow past 300 GB on Core Ultra Series 2 systems. The log files themselves are watched too.
- **Known space hogs.** GPU shader caches and installer leftovers, old GPU driver packages left in DriverStore, the Copilot app that Edge and Windows updates install silently, old Edge versions, page and hibernation files, the Windows Update cache, crash dumps, temp, VS Code leftovers, npm cache, and Playwright/Puppeteer browsers. Each row says why it is watched and what to do.
- **SSD health.** Health status for every disk. Run it elevated to also get the wear percentage.
- **Who is writing.** The processes that have written the most since they started, with a per-hour rate. A steady GB-per-hour rate at idle is what the GPU driver bugs looked like. The count is all write I/O, not only disk.

The watchlist is a plain table near the top of the script (`$script:Watch`, `$script:BadDrivers`). Add a row to watch something new. `check` changes nothing; the result goes to `check-<drive>.json`, and with `scan` into the report.

---

## Categorization

Every file gets exactly one category. Rules are evaluated **in order and the
first match wins**, which is the whole design — specific-and-large is checked
before generic-and-everywhere, so a `.dll` inside a game folder counts as the
game rather than as a loose binary.

| Category | Caught by |
|---|---|
| Virtual disks & emulators | BlueStacks, VirtualBox, VMware, WSL, Docker; `.vhdx` `.vdi` `.vmdk` |
| Games & launchers | a plain `Games\` folder, Steam, Epic, HoYoPlay, Activision, Rockstar, Battle.net, … |
| AI models & datasets | HuggingFace caches, Ollama; `.gguf` `.safetensors` `.ckpt` |
| Caches & temporary | Temp, browser caches, npm/yarn/pip, shader caches, Playwright, Puppeteer, logs |
| Windows & system | `C:\Windows`, WinSxS, pagefile, hiberfil, recovery |
| Developer tooling & SDKs | node_modules, SDKs, JDKs, Visual Studio, laragon/XAMPP, Oracle, Eclipse |
| Installed applications | Program Files, AppData, ProgramData |
| Cloud sync folders | OneDrive, Dropbox, Google Drive, iCloud |
| Disc images & installers | Downloads; `.iso` `.msi` `.exe` `.bin` |
| Video & audio / Images & design / Documents & archives | by extension |
| Other user files | anything else under `C:\Users\` |
| Unclassified | everything else |

**A large `Unclassified` bucket means the rules do not fit your machine, not
that the files are mysterious.** Open `DriveWarden.ps1`, find `$script:Categories`,
and add a path fragment. On the machine this was built against, 385 GB landed
in Unclassified on the first run purely because games lived in a plain
`D:\Games\` folder that no rule mentioned. One added fragment fixed it.

---

## Duplicates, and the best course of action

### How they are found

Three stages, so that almost nothing is hashed unnecessarily:

1. **Group by exact byte size.** Free — it comes out of the walk.
2. **Hash the first 128 KB** of everything in a group that still has company.
   This eliminates same-size-different-content in one cheap read.
3. **Full SHA256** of whatever still matches. Only genuine candidates ever
   reach this stage.

Sets that clear stage 3 are marked `confirmed`. Files above `-MaxFullHashMB`
(default 2 GB) skip stage 3 and are marked `probable` — size and first 128 KB
matched, but they were too large to read end to end. Check those two files
yourself before acting.

### What to actually do

Work top-down. The largest handful of sets is almost always most of the waste;
a thousand 4 KB duplicates are not worth your attention.

Then pick a mode, in this order of preference:

**1. Hardlink** — the best answer when both copies are on the same volume.
Every path keeps working, the bytes exist once, and the space comes back. It
cannot break a program, because nothing moves. This is the right default for
two checkouts of the same toolchain, or an app that ships identical assets in
several version folders.

```powershell
.\DriveWarden.ps1 plan -Drive D: -Mode Hardlink
```

**2. Quarantine** — when you want the copy gone but want a way back. The extra
copy moves into `<drive>\_DriveWarden_Quarantine\<timestamp>\` with its original
path preserved underneath, and a `manifest.json` records every move. Space is
only truly reclaimed when you delete that folder, which is the point: you get
to run for a week first and find out what broke.

**3. Delete** — only for things you can re-download, and only after a scan you
have actually read. There is no undo.

### What DriveWarden will never touch

**Byte-identical is not the same as redundant.** This is the single most
important thing to understand before deduplicating anything.

Database engines pre-allocate fixed-size log files. They are identical
*precisely because they are empty*. A naive deduplicator sees 124 copies of the
same 3.1 MB file and offers to reclaim 384 MB; taking that offer corrupts the
database. Git object stores are meant to contain repeated blobs. Windows owns
its own files.

So these patterns are excluded before the keep/remove decision is even made,
and **the exclusion is not overridable by a parameter** — that is deliberate:

- InnoDB internals — `#innodb_redo\`, `#ib_*`, `ibdata*`, `*.ibd`, `*.dblwr`, `undo_*`, `binlog.*`
- MySQL / laragon / XAMPP data directories
- PostgreSQL `pg_wal`, `pg_xact`, and data directories
- MongoDB journals
- Oracle `oradata`, `*.dbf`
- `.git\` and `.svn\` object stores
- `C:\Windows`, `C:\Program Files*`, System Volume Information, `$RECYCLE.BIN`
- `pagefile.sys`, `hiberfil.sys`, `swapfile.sys`, `bootmgr`
- DriveWarden's own quarantine

If **any** member of a duplicate set sits in one of those, the **entire set is
skipped**. A set only means anything as a whole, and a half-resolved data
directory is worse than an untouched one. Apply the same rule if you are ever
doing this by hand.

### Identical bytes are not always the same file

This one is easy to get wrong, and the consequences are silent.

`vim` ships `ex.exe`, `view.exe`, `rview.exe` and `rvim.exe` as **the same
executable**, dispatching on `argv[0]`. They hash identically. Delete three of
them to "save space" and `view` and `rvim` stop existing. Apache and PHP each
load their own copy of `icudt72.dll` from their own directory. A game opens an
asset by a fixed path and does not care that an identical byte sequence exists
two folders over.

So in `Quarantine` and `Delete` mode, the unit of decision is **the application
tree, not the file**:

- Copies are grouped by their first two path segments (`D:\laragon`, `D:\Git`).
- A tree you named with `-PreferRemove` is stale: its copies can go.
- Every other tree **keeps all of its copies**. Not one — all of them.
- If no tree is marked stale, the set is skipped, with a note telling you to
  either use `-Mode Hardlink` or name a tree explicitly.
- The exception is a plain user folder — `Downloads`, `Documents`, `Desktop`,
  `Pictures`, `Videos`, `Music` — where a second copy really is just a second
  copy, and the newest one wins.

`Hardlink` mode has none of these restrictions, because it removes nothing:
every path and every name survives, and the bytes are stored once. That is why
it is the recommended mode for duplicates inside an application.

### Which copy survives

Where a choice is genuinely open, the keeper is picked by, in order:

1. `-PreferKeep` regex match (+100)
2. `-PreferRemove` regex match (−100)
3. most recently modified
4. shortest full path

The recency tie-break is usually right: between two copies of a toolchain, the
one you are actually using is the one something has written to lately.

---

## Safety model

- `scan`, `search` and `plan` contain no code that deletes, moves or modifies.
- `apply` is the only verb that writes, and it needs `-Execute` on top of that.
- Every path is re-checked at action time. A stale plan cannot act on a file
  that has since changed size, moved, or become protected.
- The protected-path list is checked again inside `apply`, not just in `plan`.
- Quarantine writes a manifest before you need it, not after.

---

## Output files

| File | What it is |
|---|---|
| `index-<drive>.csv` | every file: path, bytes, modified, extension, category |
| `scan-<drive>.json` | category totals, largest files, duplicate sets |
| `plan-<drive>.json` | the action list — read this before `apply` |
| `report-<drive>.html` | the dashboard, opened automatically after a scan |
| `diff-<drive>.json` | the last `diff` result |
| `check-<drive>.json` | the last `check` result |
| `history\scan-<drive>-<stamp>.json` | previous scans, kept for `diff` |
| `<drive>\_DriveWarden_Quarantine\<stamp>\manifest.json` | restore data |

---

## Limitations

- Windows only. It leans on NTFS, Authenticode and the Windows path model.
- `Hardlink` mode is same-volume only; NTFS hard links cannot cross drives.
- A scan is a point-in-time snapshot. Re-scan before acting on an old plan —
  `apply` will skip anything that changed, but a fresh scan is better.
- Duplicate detection ignores files below `-DupeMinMB` (default 1 MB).
- It is not antivirus and makes no claims about whether a file is malicious.

---

## Why the safety rules look like this

Every exclusion in this tool exists because a naive version of it proposed
something destructive on a real machine, and the proposal was read before it
ran:

- 124 identical 3.1 MB files in a MySQL `#innodb_redo` directory, offered up as
  384 MB of free space. They are identical because they are pre-allocated and
  empty. Taking that offer corrupts the database.
- `ex.exe`, `view.exe`, `rview.exe` and `rvim.exe` inside a Git install, each
  one a byte-perfect copy of the others, and each one needed.
- Apache's `icudt72.dll`, proposed for removal because PHP shipped the same file.
- A game's `global-metadata.dat`, proposed for removal from `Native\` because an
  identical copy sat in `Managed\`.

None of those would have been caught by hashing alone. That is the entire
argument for `plan` being a separate verb that writes a file you read.

## License

MIT.
