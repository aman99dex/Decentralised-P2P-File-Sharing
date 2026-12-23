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
	"strings"
	"time"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/dht"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/direct"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/relay"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/safepath"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/secure"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/session"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/transfer"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/wordcode"
)

// version is replaced at release time: go build -ldflags "-X main.version=v0.1.0".
var version = "dev"

const usageText = `p2p — encrypted peer-to-peer file sending

Usage:
  p2p send [--relay host:port | --bootstrap a,b] [--relay-only] <path>
                                           send a file or folder; prints a code to give the receiver
  p2p receive [--relay host:port | --bootstrap a,b] [--relay-only] [--dest dir]
                                           receive files (asks for the code; or set P2P_CODE)
  p2p relay [--listen :4001] [--public host:port] [--bootstrap a,b]
                                           run a public relay; with --public it also joins the DHT
  p2p share [--bootstrap a,b] <path>       share a file or folder with a link anyone can download from
  p2p get [--bootstrap a,b | --peer a,b] [--dest dir] [--seed]
                                           download from a share link (typed at the prompt, or P2P_LINK)
  p2p version                              print the version

The relay can also be set with P2P_RELAY. --bootstrap (or P2P_BOOTSTRAP) lists relay addresses
that form a DHT: the receiver finds the sender's relay from the code, so no single relay has to
be known or trusted in advance. By default the peers try a direct connection and
use the relay only as a fallback; --relay-only skips the direct attempt. Share providers must be reachable: a public address, your LAN, or a port-forward.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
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
		fmt.Fprintf(stderr, "p2p %s: %v\n", args[0], err)
		return 1
	}
}

var errUsage = errors.New("usage error")

func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("p2p "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func relayAddr(flagVal string) (string, error) {
	if flagVal == "" {
		flagVal = os.Getenv("P2P_RELAY")
	}
	if flagVal == "" {
		return "", fmt.Errorf("%w: no relay configured; pass --relay host:port or set P2P_RELAY (run your own with `p2p relay`)", errUsage)
	}
	return flagVal, nil
}

func cmdSend(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("send", stderr)
	relayFlag := fs.String("relay", "", "relay address host:port")
	bootFlag := fs.String("bootstrap", "", "comma-separated relay/DHT addresses (DHT mode)")
	relayOnly := fs.Bool("relay-only", false, "do not try a direct connection")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("%w: want exactly one path to send", errUsage)
	}
	rdv, err := newRendezvous(*relayFlag, *bootFlag)
	if err != nil {
		return err
	}
	m, err := manifest.Scan(fs.Arg(0))
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Sending %s\n", manifest.Summary(safepath.Display(m.Name), len(m.Files), m.Total()))

	words, err := wordcode.New()
	if err != nil {
		return err
	}
	ep, err := direct.NewEndpoint()
	if err != nil {
		return err
	}
	defer ep.Close()
	pending, senderPub, err := rdv.allocate(ctx, ep)
	if err != nil {
		return err
	}
	defer pending.Close()
	fmt.Fprintf(stdout, "Code: %s\nWaiting for receiver…\n", wordcode.Code(pending.Nameplate, words))

	st, err := pending.Wait(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	sess, err := session.Handshake(st, true, pending.Nameplate, words, senderPub)
	if err != nil {
		return err
	}
	c, closePath, err := choosePath(ctx, ep, st, sess, true, pending.Observed, *relayOnly, stdout)
	if err != nil {
		return err
	}
	defer closePath()
	total := m.Total()
	bar := newProgress(stdout)
	if err := transfer.Send(c, m, func(sent int64) { bar(sent, total) }); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "\nDone ✓")
	return nil
}

func cmdReceive(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlags("receive", stderr)
	relayFlag := fs.String("relay", "", "relay address host:port")
	bootFlag := fs.String("bootstrap", "", "comma-separated relay/DHT addresses (DHT mode)")
	relayOnly := fs.Bool("relay-only", false, "do not try a direct connection")
	dest := fs.String("dest", ".", "folder to save into")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: the code is typed at the prompt, never on the command line (ADR-0008)", errUsage)
	}
	rdv, err := newRendezvous(*relayFlag, *bootFlag)
	if err != nil {
		return err
	}
	in := bufio.NewReader(stdin)
	code := strings.TrimSpace(os.Getenv("P2P_CODE"))
	if code == "" {
		fmt.Fprint(stdout, "Code: ")
		if code, err = readLine(in); err != nil {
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
	c, closePath, err := choosePath(ctx, ep, st, sess, false, st.Observed, *relayOnly, stdout)
	if err != nil {
		return err
	}
	defer closePath()
	bar := newProgress(stdout)
	res, err := transfer.Receive(c, transfer.Options{
		Dest: *dest,
		Confirm: func(name string, files int, total int64) bool {
			fmt.Fprintf(stdout, "Receive %s from peer? [y/N] ", manifest.Summary(name, files, total))
			a, _ := readLine(in)
			return strings.EqualFold(a, "y") || strings.EqualFold(a, "yes")
		},
		Progress: bar,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "\nverified ✓  saved to %s\n", *dest+string(os.PathSeparator)+res.Name)
	return nil
}

// choosePath tries to upgrade to a direct connection and reports which path the transfer
// will use. On any failure to go direct it quietly stays on the relayed, already
// end-to-end encrypted session. The returned func releases whatever path is in use.
func choosePath(ctx context.Context, ep *direct.Endpoint, st *relay.Stream, sess *session.Session, isSender bool,
	observed string, relayOnly bool, out io.Writer) (*secure.Conn, func(), error) {
	if !relayOnly {
		c, info, err := direct.Upgrade(ctx, ep, sess, isSender, direct.Options{Observed: observed})
		switch {
		case err == nil:
			fmt.Fprintf(out, "Connected (direct, %d ms, end-to-end encrypted).\n", info.RTT.Milliseconds())
			go st.Close() // the relay is no longer needed
			return c, info.Close, nil
		case !errors.Is(err, direct.ErrNoDirect):
			return nil, nil, err
		}
	}
	fmt.Fprintln(out, "Connected (relayed, end-to-end encrypted).")
	return sess.Conn, func() {}, nil
}

func cmdRelay(ctx context.Context, args []string, stderr io.Writer) error {
	fs := newFlags("relay", stderr)
	listen := fs.String("listen", ":4001", "UDP address to listen on")
	public := fs.String("public", "", "this relay's public host:port; setting it also runs a DHT node")
	boot := fs.String("bootstrap", "", "comma-separated addresses of existing DHT nodes to join")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg := relay.DefaultConfig(*listen)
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

func readLine(r *bufio.Reader) (string, error) {
	s, err := r.ReadString('\n')
	if err != nil && (err != io.EOF || s == "") {
		return "", err
	}
	return strings.TrimSpace(s), nil
}

// newProgress returns a callback that redraws a one-line bar, at most ten times a second.
func newProgress(w io.Writer) func(done, total int64) {
	var last time.Time
	start := time.Now()
	return func(done, total int64) {
		if now := time.Now(); done < total && now.Sub(last) < 100*time.Millisecond {
			return
		}
		last = time.Now()
		pct, rate := 100, float64(0)
		if total > 0 {
			pct = int(done * 100 / total)
		}
		if el := time.Since(start).Seconds(); el > 0 {
			rate = float64(done) / el
		}
		const width = 28
		fill := width * pct / 100
		fmt.Fprintf(w, "\r▕%s%s▏ %3d%%  %s / %s  %s/s ", strings.Repeat("█", fill), strings.Repeat(" ", width-fill),
			pct, manifest.HumanBytes(done), manifest.HumanBytes(total), manifest.HumanBytes(int64(rate)))
	}
}
