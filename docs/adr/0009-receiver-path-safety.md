# ADR-0009: The receiver treats every name from the sender as hostile

- **Status:** Accepted, 2026-10-16. Added after the adversarial review, which rated this
  CRITICAL.
- **Evidence:** the croc 2023 security audit (issues 3.1–3.3, path traversal), via
  oss-security

## Context
Anyone who has the code, or who guessed it (a 1-in-16.7M chance per guess), controls the manifest. If
the receiver writes whatever paths the sender names, a malicious sender can:
- write outside the target directory (`../../.ssh/authorized_keys`, `C:\Windows\…`);
- abuse Windows reserved names (`CON`, `NUL`) and alternate data streams (`a.txt:ads`);
- plant symlinks that redirect later writes;
- inject ANSI escape codes into the `Receive …? [y/N]` prompt, to change what the user sees.

croc's audit found exactly this class of bug.

## Decision
A single function, `safePath(dest, name)`, is the **only** way a manifest name becomes a
filesystem path. Its job is to reject anything dangerous.

**It rejects:**
- empty names;
- absolute paths and drive letters;
- `..` path segments;
- backslashes in names (the wire format uses `/` only);
- NUL and other control characters;
- `:` anywhere in the name;
- trailing dots or spaces;
- Windows reserved names (CON, PRN, AUX, NUL, COM1–9, LPT1–9), with or without an
  extension;
- names longer than 255 bytes per segment or 4096 bytes in total;
- duplicate names after case-folding, since Windows and macOS are case-insensitive.

**When writing:**
- the cleaned path must stay inside `dest` (checked with `filepath.Rel` after `Clean`);
- files are created with `O_EXCL` (never overwritten without asking);
- no symlink is ever created or followed, and every created directory is checked with
  `Lstat`.

**Display:** every sender-controlled string (names, counts, sizes) has control characters
stripped before it's printed.

**Testing:** fuzz `safePath` with the property *"output is inside `dest`, or an error"*,
plus a table of known-bad inputs, on both Windows and Linux runners in CI.

## Consequences
Some legitimate but exotic filenames are rejected. That's the right trade-off, and the error
message names the rule that rejected the file.

## Update, 2026-12-24
Checking a path and then opening it leaves a gap in which another local process can swap a
directory for a symlink. All writes now go through `os.Root`, which refuses to leave the
destination at the moment of opening, on every OS. In addition:
- **The name at the prompt must match the files.** The offer carries a name, and the file list
  arrives with it; every path must be that name or sit below it. Before this, a sender could offer
  `holiday.jpg` and deliver `.bashrc`.
- **A finished file is hard-linked into place, then the partial is removed.** A link fails if the
  target exists, so there is no moment in which an existing file can be replaced. File systems
  without hard links (exFAT) fall back to a check and a rename.
- Names ending in `.p2ppart` are refused, because that is what our own partial files are called.
- The prompt also strips Unicode format characters: a right-to-left override can make `exe.gpj`
  read as `jpg.exe`.

**One receiver per name, from opening the folder to closing it.** Two receives of `report.pdf` into
one folder wrote into one `.p2ppart`, and one of them reported "verified" for a file with the
other's bytes in it. A receive now holds an OS lock on `<name>.p2plock`, where the name is the
top-level one from the offer.

| Option | Why not |
|---|---|
| Create the lock file with `O_EXCL` | A crash leaves it behind and blocks every later resume |
| Lock each `.p2ppart` | One open file per file received; a large folder runs out of descriptors |
| A random partial name per receive | Nothing to resume from |
| **Lock one file per offered name (chosen)** | The kernel releases the lock when the process dies; an empty file may stay behind, which blocks nobody |

It is `flock` on Unix, from the standard library, and `LockFileEx` on Windows, from
`golang.org/x/sys`. That module becomes a direct dependency; it was already in the build through
quic-go. On a file system without locks we go on without one, so there two simultaneous receives of
one name are not detected.

Known limit: the lock is per folder and top-level name. Receiving the folder `album` into `d` while
another receive writes `x` into `d/album` takes two different locks, and if the first folder contains an
`x` too, they can share a partial. Locking every partial would close this at the price of an open file for
each file received.

**Long names.** `.p2ppart` made a legal name of 248 to 255 bytes too long to create. Its end is then
replaced by a hash, for the partial file only.

**A partial that cannot be removed** once the final file is linked into place is not an error: the
file has been received. But it is then a second name for the finished file, wherever that is moved, and
writing to it would overwrite the finished file. So a partial with more than one link is never written to: the next
receive removes it and starts fresh, or fails if it cannot.

## What an interviewer might ask
- *Where's the trust boundary?* The PAKE proves who you're talking to. It doesn't prove
  that person is benign.
- *Why `filepath.Rel` after `Clean`, rather than checking for the string `..`?* String
  checks miss encodings and platform quirks. Asking "is the resolved path inside `dest`?"
  checks the property you actually care about.
