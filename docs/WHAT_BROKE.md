# What broke

Real bugs found in this code by reading it as an attacker, running it as real processes, and
running it on machines other than the one it was written on. Each entry says what a user or an
attacker would have seen, why it happened, and which test now fails if it comes back.

**How each was found matters**, so the entries are in groups: shown failing first by a
regression test, found by an independent review, found by running real processes, and found by reading (fixed, but never seen
failing in the old code).

## Shown failing by a test, then fixed

**A half-finished folder with an empty file in it could never be resumed.** The receiver refused
with "already exists". The empty file had been finished in the first run, and the
no-overwrite rule treated our own finished work as somebody else's. A file that already has exactly
the offered content now counts as done. *`internal/transfer/regress_test.go`*

**The prompt could show a name the files did not have.** `Receive holiday.jpg? [y/N]` came from
one field and the paths from another, and nothing compared them. A sender could offer
`holiday.jpg` and deliver `.bashrc` into your home directory. Every path must now be the offered
name or sit under it. *`internal/transfer/regress_test.go`, and the swarm's own version in
`TestIndexNameMustMatchFiles`*

**A silent peer hung the other side for ever.** Connect, then say nothing: the handshake read
had no deadline. A deadline on the connection was not enough, because QUIC keep-alives hold a
connection open while nothing arrives on the stream. *`internal/session/regress_test.go`*

**A file list with no end.** The receiver read names until the sender said stop, and
checked them afterwards. Names are now checked as they arrive, under a 32 MiB cap.
*`internal/transfer/regress_test.go`*

**A DHT identity could be borrowed.** A node proves its ID by signing the asker's nonce. Mallory
could pass Alice's nonce to Bob, hand Bob's signature back, and be filed as Bob at Mallory's
address. The nonce proved the signature was fresh, not that it was meant for this
connection. It now also covers a value exported from the TLS session, which differs on
Mallory's two connections. *`internal/dht/regress_test.go`*

**A DHT node filled up once and stayed full.** Expired records were skipped when read but only
removed when their own key was written again.
*`internal/dht/regress_test.go`*

**One DHT answer could cost seconds of CPU.** The lookup accepted any number of contacts in an
answer and hashed every public key again on every comparison while sorting. A flood overran a
2 s deadline by 7.4 s, because the deadline was only checked between rounds.
*`internal/dht/regress_test.go`*

**A lookup returned a record for a different key.** The signature was checked, the subject was
not. *`internal/dht/regress_test.go`*

## Found by an independent review of the finished branch

By then every test above was green in CI. Each of these was reproduced first, then fixed.
The last lines of each entry say why our own tests had missed it.

**Two idle relays used most of a CPU core.** A request from a server carries the server's address, and the
other side pings that address to check it. The ping was a request from a server as well, so it was
checked in turn, without end. Our test counts 84,259 packets in two seconds between two idle nodes on
the old code. *Missed because* every test asked whether lookups give the right answer. The
50-node simulation took 60 seconds; we had noticed, could not explain it, and left it.
*`TestIdleNodesAreSilent`*

**"Verified" was printed over a file with the wrong content.** Two receives of `report.pdf` into one
folder shared one partial file. Each checked its chunks in memory, and each wrote over the
other's. *Missed because* every test ran one receive per folder. Verifying what arrives is not
the same as verifying what ends up on the disk. *`TestTwoReceivesOfOneNameDoNotMix`,
`TestClaimEndsWithTheProcess`*

**One hostile seeder could block a download that honest seeders could serve.** It sent the Merkle
nodes one level up as the list of leaves. They hash to the same root, so the list was accepted, and
no honest chunk matched it. *Missed because* our corrupt seeder corrupted data and told the truth
about the structure. *`TestInteriorNodesAreNotLeaves`*

**Editing a shared file leaked it to people without the key.** Chunks are sealed when they are asked for,
with the chunk number as the nonce. After an edit, the same key and nonce sealed a second plaintext, and
the XOR of the two ciphertexts is the XOR of the two versions. ADR-0012 said "the same
plaintext, always", and nothing enforced it. *Missed because* the downloader rejected the chunk, so the
test for a damaged seeder passed. The damage was done when the bytes left.
*`TestChangedFileIsNotServed`*

**"One guess per code" was false.** A DHT receiver ran the PAKE with the author of every record under the
nameplate, up to 24, and someone in the middle of a relay gets one guess at each side. The number
is now at most three per `receive`, and the documents give the real counts. *Missed because* we tested one
run of the PAKE and wrote the claim about the whole code. *`TestForgedRecordsGetFewGuesses`,
`TestTwoForgedRecordsDoNotBlockTheSender`*

**A slow seeder made a download slower than having no second seeder.** It took 16 requests, and the fast
seeder, long finished, could repeat them only once 8 chunks were left. With a seeder at 60 kB/s next
to an unlimited one, 10 MB took 35 s before and 0.2 s after on the same laptop. *Missed because* every
seeder in our tests had the same speed. *`TestSlowSeederDoesNotHoldUpFastOne`*

**Smaller ones.** Nodes that gave a hostname escaped the limit per subnet
(`TestSubnetCapCountsRealAddresses`). A computer with many addresses made a DHT record over the size
limit and retried for ever (`TestProviderRecordFitsWithManyAddresses`). One lying node could change
the address we announce (`TestOneLiarCannotChangeOurAddress`). A received file was reported as failed when
Windows would not remove the partial (`TestCommitSucceedsWhenThePartCannotBeRemoved`). Names of 248 to 255
bytes could not be received (`TestLongNames`).

## Found by checking those fixes again

**One of the fixes could destroy a file that had been received.** A finished file is hard-linked to its
final name, and then the `.p2ppart` name is removed. If the removal failed, we used to report an
error; the review called that wrong, because the file was in place, so we made it silent. Nobody
asked what the left-over name was. It was not a copy, it was the same file. Move the finished file somewhere
safe, receive a new version, and the new version was written through the left-over name into the file you
had moved. A crash between the two steps did the same, and had since hard links were
introduced. A partial with a second name is now removed before anything is written, and the receive
fails if it cannot be. *Missed because* the test for the silent removal checked the return value and the
clean-up, not what the next receive would do. *`TestLeftOverPartialDoesNotOverwriteTheFinishedFile`,
`TestLeftOverPartialThatCannotBeRemovedIsAnError`*

**One forged record could hang `receive` for ever.** We had just written that two forgers cannot
block a rendezvous. That was tested with forgers who answer. A relay that accepts the connection and
says nothing was waited for without limit, because keep-alives hold the connection open. A relay
now has 10 seconds, name lookup included. *`TestSilentRelay`, `TestTwoForgedRecordsDoNotBlockTheSender`*

**Receiving failed on NFS without a lock service**, although a comment said such file systems were
handled. The error there (`ENOLCK`) is not one Go calls "unsupported". Tested on the error value only, not
on a real NFS mount. *`TestFilesystemWithoutLocks`*

## Found by running real processes

**Behind a symmetric NAT we used the relay although a direct path existed.** With the sender behind
a full-cone NAT and the receiver behind a symmetric one, the receiver's punch packets *arrived*,
from a port nobody had listed, and we ignored them. The sender now dials the address they came
from. The NAT lab showed `relayed`, 6.7 s before and `direct`, 0.9 s after.
*`TestSenderLearnsAddressFromPunchPackets`, `lab/matrix.sh`*

**"Announced to the DHT" was printed before anything had been announced.** Publishing ran in the
background and the message did not wait for it. With one dead node in the DHT, a downloader who
used the link straight away was told that nobody was sharing it. If publishing failed, the next try
was eight minutes away. The message now follows the first stored copy, and a failure is retried after a
minute. *`scripts/e2e.sh`*

**Two terminals on one Windows laptop could not find each other on the LAN.** Go turns multicast
loopback off on a listening socket. POSIX systems apply that option to packets *sent* from the
socket, so it does no harm there. Windows applies it to packets *received*. *`TestLANWithoutRelay`
on the Windows runner*

**LAN mode found the peer, then failed the handshake.** The side that accepted the QUIC connection
waited for a stream; the side that dialed opened one and waited for the first message. But a QUIC
stream does not exist for the other end until a byte is sent on it, and the PAKE makes the
accepting side speak first. Each waited for the other. The accepting side now opens the stream.
*`TestLANWithoutRelay`*

**A fix that made Windows 20 to 90 times slower.** To stop holding one descriptor per file in a big
folder, the swarm opened and closed the partial file for every chunk. One test went from
0.15 s to between 2.9 and 13.9 s on Windows (probably the virus scanner, which looks at a file when
it is closed; not confirmed). It now keeps up to 64 files open.

## Found by reading; not seen failing first

- **Ctrl-C did nothing once a transfer had started.** The signal cancelled a context that the
  transfer never looked at. It now aborts the connection, so the other side hears at once.
- **The sender learned of a full disk only after sending everything.** Nobody read the
  receiver's messages during the transfer. The sender now listens while it sends.
  *Checked with a full tmpfs in `scripts/e2e.sh`.*
- **Error messages sent to the peer contained local paths**, including the user name.
- **The upload limiter lost its overshoot on every wait.** A sleep always ends a little late, and the
  schedule restarted from "now" each time, so the real rate stayed below the cap. The swarm speedup
  benchmark went from 1.94x (busy Windows laptop) to 3.90x (idle Linux machine) after the fix. Both
  the code and the machine changed between the two runs, so we cannot say how much each did.
- **A check-then-open race on the receiving side.** Another local process could swap a directory for
  a symlink between the two. All writes go through `os.Root` now.
- **Relay limits per IP address do nothing for IPv6**, where one customer has 2^64 addresses. The
  limit is now per /64. The relay also had no cap on total connections or on traffic per day.
- **A receiver could claim a code at the moment it expired** and be left waiting for a sender who had
  been told that nobody came.
- **Concurrent progress callbacks, workers still writing after a cancelled download, an unbounded
  DHT connection pool.**

## Broken tests and tools, which hid the rest

- **The first NAT lab passed every case without any NAT traversal**: Docker's host routed the two
  private networks to each other. See
  [research/nat-lab-results.md](research/nat-lab-results.md).
- **A test deadline that only a slow machine reaches.** The 40-node DHT test passed on Linux and
  Windows and hit its 60 s limit on the macOS runner with the race detector on.
- **The end-to-end script was too slow for its own subject.** It meant to kill a receiver half way
  through 150 MB; on the CI machine the transfer finished before the script looked.
