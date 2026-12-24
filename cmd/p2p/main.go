// Command p2p sends files directly between two computers, end-to-end encrypted.
//
// See SPEC.md for what it does and docs/adr/ for why it is built this way.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/dht"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/direct"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/lan"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/qtls"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/relay"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/safepath"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/secure"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/session"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/transfer"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/wordcode"
)

// version is replaced at release time: go build -ldflags "-X main.version=v0.1.0".
var version = "dev"

const usageText = `p2p: encrypted peer-to-peer file sending

Usage:
  p2p send <path>          send a file or folder; prints a code to give the receiver
  p2p receive              receive files; asks for the code (or set P2P_CODE)
  p2p share <path>         share with a link that anyone can download from
  p2p get                  download from a share link; asks for it (or set P2P_LINK)
  p2p relay                run a relay
  p2p version              print the version

How the two sides meet (send and receive need the same choice):
  (nothing)                on the local network; no relay and no internet needed
  --relay host:port        through this relay (or P2P_RELAY)
  --bootstrap a,b          through a DHT of relays (or P2P_BOOTSTRAP)
With a relay the peers still try a direct connection first and use the relay only when that
fails. No public relay exists yet: run your own with "p2p relay" on a reachable machine.

Options:
  send, receive   --relay-only        do not try a direct connection
  receive, get    --dest dir          folder to save into (default: here)
                  --yes               accept without asking
  get             --peer a,b          download from these addresses
                  --seed              keep sharing afterwards (needs --bootstrap)
  share, get      --upload-limit N    cap upload speed in MB/s
  relay           --listen :4001      UDP address to listen on
                  --public host:port  the relay's public address; also runs a DHT node
                  --bootstrap a,b     join the DHT these relays form
                  --daily-gb N        stop forwarding after N GB a day
  all but relay   --json              one JSON object per line instead of text
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	context.AfterFunc(ctx, stop) // the first Ctrl-C stops cleanly; a second one kills us
	if len(os.Args) < 2 || os.Args[1] != "relay" {
		// quic-go logs a warning when the UDP buffers are small, as they are on a stock Linux. It
		// is useful to whoever runs a relay, and noise to someone sending a file.
		_ = os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")
	}
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run holds all of main's logic and returns the process exit code. Taking its inputs and
// outputs as parameters (instead of using os.Args and os.Stdout directly) is what makes it
// testable without starting a process.
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	var err error
	switch args[0] {
	case "version":
		fmt.Fprintln(stdout, "p2p", version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	case "send":
		err = cmdSend(ctx, args[1:], stdout, stderr)
	case "receive":
		err = cmdReceive(ctx, args[1:], stdin, stdout, stderr)
	case "relay":
		err = cmdRelay(ctx, args[1:], stderr)
	case "share":
		err = cmdShare(ctx, args[1:], stdout, stderr)
	case "get":
		err = cmdGet(ctx, args[1:], stdin, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "p2p: unknown command %q\n\n%s", args[0], usageText)
		return 2
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errUsage):
		fmt.Fprintf(stderr, "p2p %s: %v\n", args[0], err)
		return 2
	default:
		fmt.Fprintf(stderr, "p2p %s: %s\n", args[0], explain(ctx, err))
		if ctx.Err() != nil {
			return 130 // the shell convention for "stopped by Ctrl-C"
		}
		return 1
	}
}

var errUsage = errors.New("usage error")

func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("p2p "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func cmdSend(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("send", stderr)
	relayFlag := fs.String("relay", "", "relay address host:port")
	bootFlag := fs.String("bootstrap", "", "comma-separated relay/DHT addresses (DHT mode)")
	relayOnly := fs.Bool("relay-only", false, "do not try a direct connection")
	asJSON := fs.Bool("json", false, "print JSON events")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("%w: want exactly one path to send", errUsage)
	}
	u := newUI(stdout, *asJSON)
	rdv := newRendezvous(*relayFlag, *bootFlag)
	m, err := manifest.Scan(fs.Arg(0))
	if err != nil {
		return err
	}
	if err := safepath.CheckOffer(m.Name, m.Paths()); err != nil {
		return fmt.Errorf("the receiver would refuse this: %w", err)
	}
	u.say("Sending %s\n", manifest.Summary(safepath.Display(m.Name), len(m.Files), m.Total()))

	words, err := wordcode.New()
	if err != nil {
		return err
	}
	ep, err := direct.NewEndpoint(lan.ALPN)
	if err != nil {
		return err
	}
	defer ep.Close()
	w, err := rdv.allocate(ctx, ep)
	if err != nil {
		return err
	}
	defer w.close()
	code := wordcode.Code(w.nameplate, words)
	u.event("code", map[string]any{"code": code})
	u.say("Code: %s\n", code)
	if rdv.mode() == "lan" {
		u.say("Waiting for a receiver on this network… (pass --relay to reach other networks)\n")
	} else {
		u.say("Waiting for receiver…\n")
	}

	st, err := w.wait(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	defer context.AfterFunc(ctx, st.Abort)()
	sess, err := session.Handshake(st, true, w.nameplate, words, w.senderPub)
	if err != nil {
		return err
	}
	c, closePath, err := choosePath(ctx, ep, st, sess, true, w.observed, rdv.mode(), *relayOnly, u)
	if err != nil {
		return err
	}
	defer closePath()
	total := m.Total()
	bar, summary := u.progress()
	if err := transfer.Send(c, m, bar); err != nil {
		return err
	}
	u.event("done", map[string]any{"bytes": total})
	u.say("%s\nDone ✓\n", summary())
	return nil
}

func cmdReceive(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlags("receive", stderr)
	relayFlag := fs.String("relay", "", "relay address host:port")
	bootFlag := fs.String("bootstrap", "", "comma-separated relay/DHT addresses (DHT mode)")
	relayOnly := fs.Bool("relay-only", false, "do not try a direct connection")
	dest := fs.String("dest", ".", "folder to save into")
	yes := fs.Bool("yes", false, "accept the files without asking")
	asJSON := fs.Bool("json", false, "print JSON events")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: the code is typed at the prompt, never on the command line, where other users can see it", errUsage)
	}
	u := newUI(stdout, *asJSON)
	rdv := newRendezvous(*relayFlag, *bootFlag)
	in := bufio.NewReader(stdin)
	code := strings.TrimSpace(os.Getenv("P2P_CODE"))
	if code == "" {
		u.say("Code: ")
		var err error
		if code, err = readLine(ctx, in); err != nil {
			return fmt.Errorf("no code given: %w", err)
		}
	}
	nameplate, words, err := wordcode.Parse(code)
	if err != nil {
		return err
	}
	ep, err := direct.NewEndpoint()
	if err != nil {
		return err
	}
	defer ep.Close()
	st, sess, err := rdv.claim(ctx, ep, nameplate, words)
	if err != nil {
		return err
	}
	defer st.Close()
	defer context.AfterFunc(ctx, st.Abort)()
	c, closePath, err := choosePath(ctx, ep, st, sess, false, st.Observed, rdv.mode(), *relayOnly, u)
	if err != nil {
		return err
	}
	defer closePath()
	bar, summary := u.progress()
	res, err := transfer.Receive(c, transfer.Options{
		Dest: *dest, Confirm: u.confirm(ctx, in, *yes, "Receive"), Progress: bar,
	})
	if err != nil {
		return err
	}
	saved := filepath.Join(*dest, res.Name)
	u.event("done", map[string]any{"bytes": res.Total, "path": saved})
	u.say("%s\nverified ✓  saved to %s\n", summary(), saved)
	return nil
}

// choosePath tries to upgrade to a direct connection and reports which path the transfer
// will use. On any failure to go direct it quietly stays on the relayed, already
// end-to-end encrypted session. The returned func releases whatever path is in use.
func choosePath(ctx context.Context, ep *direct.Endpoint, st *qtls.Stream, sess *session.Session, isSender bool,
	observed, mode string, relayOnly bool, u *ui) (*secure.Conn, func(), error) {
	if mode == "lan" {
		u.event("connected", map[string]any{"path": "lan"})
		u.say("Connected (lan, end-to-end encrypted).\n")
		return sess.Conn, func() {}, nil
	}
	if !relayOnly {
		c, info, err := direct.Upgrade(ctx, ep, sess, isSender, direct.Options{Observed: observed})
		switch {
		case err == nil:
			u.event("connected", map[string]any{"path": "direct", "rtt_ms": info.RTT.Milliseconds()})
			u.say("Connected (direct, %d ms, end-to-end encrypted).\n", info.RTT.Milliseconds())
			go st.Close() // the relay is no longer needed
			stop := context.AfterFunc(ctx, info.Abort)
			return c, func() { stop(); info.Close() }, nil
		case !errors.Is(err, direct.ErrNoDirect):
			return nil, nil, err
		}
	}
	u.event("connected", map[string]any{"path": "relayed"})
	u.say("Connected (relayed, end-to-end encrypted).\n")
	return sess.Conn, func() {}, nil
}

func cmdRelay(ctx context.Context, args []string, stderr io.Writer) error {
	fs := newFlags("relay", stderr)
	listen := fs.String("listen", ":4001", "UDP address to listen on")
	public := fs.String("public", "", "this relay's public host:port; setting it also runs a DHT node")
	boot := fs.String("bootstrap", "", "comma-separated addresses of existing DHT nodes to join")
	daily := fs.Int64("daily-gb", 0, "stop forwarding after this many GB a day (0 = unlimited)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: relay takes no arguments", errUsage)
	}
	cfg := relay.DefaultConfig(*listen)
	cfg.DailyBytes = *daily * 1e9
	var node *dht.Node
	srv, err := relay.Listen(cfg)
	if err != nil {
		return err
	}
	if *public != "" {
		if node, err = dht.New(srv.Transport(), dht.Options{Addr: *public, MaxSubnet: 2}); err != nil {
			return err
		}
		srv.SetDHT(node)
	}
	fmt.Fprintf(stderr, "relay listening on %s (UDP)\n", srv.Addr())
	if node != nil {
		go func() {
			if *boot == "" {
				return
			}
			bctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			if err := node.Bootstrap(bctx, strings.Split(*boot, ",")); err != nil {
				fmt.Fprintf(stderr, "dht bootstrap failed: %v\n", err)
				return
			}
			fmt.Fprintf(stderr, "joined the DHT (%d contacts)\n", node.Size())
		}()
	}
	return srv.Serve(ctx)
}
