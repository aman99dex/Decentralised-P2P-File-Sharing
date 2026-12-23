package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/dht"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/direct"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/safepath"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/swarm"
)

// providerValue encodes as many addresses as fit in a DHT record. A machine with Docker, a VPN and
// several IPv6 addresses can have more than that; the first ones matter most, since the list
// starts with our public address.
func providerValue(addrs []string) (val []byte, used []string) {
	for n := len(addrs); ; n-- {
		val, _ = json.Marshal(map[string][]string{"addrs": addrs[:n]})
		if len(val) <= dht.MaxValue || n == 0 {
			return val, addrs[:n]
		}
	}
}

// announce keeps a signed provider record for root in the DHT fresh (records live 10 minutes)
// until ctx ends. The record lists the addresses downloaders can dial.
func announce(ctx context.Context, node *dht.Node, ep *direct.Endpoint, root [32]byte, u *ui, stderr io.Writer) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	told := false
	for seq := uint64(1); ctx.Err() == nil; seq++ {
		val, addrs := providerValue(ep.Candidates(node.Observed()))
		rec := dht.NewRecord(priv, dht.ProviderKey(root), val, seq, dht.MaxTTL)
		wait := dht.MaxTTL * 4 / 5
		n, err := node.Publish(ctx, rec)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			wait = time.Minute
			fmt.Fprintf(stderr, "could not announce to the DHT, trying again in a minute: %v\n", err)
		case !told:
			told = true
			u.event("announced", map[string]any{"nodes": n})
			u.say("Announced on %d DHT node(s) as %s. Seeding; press Ctrl-C to stop.\n", n, strings.Join(addrs, ", "))
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
}

func cmdShare(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("share", stderr)
	bootFlag := fs.String("bootstrap", "", "comma-separated relay/DHT addresses, to announce this share")
	asJSON := fs.Bool("json", false, "print JSON events")
	upload := fs.Float64("upload-limit", 0, "cap upload speed in MB/s (0 = unlimited)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("%w: want exactly one path to share", errUsage)
	}
	u := newUI(stdout, *asJSON)
	u.say("Hashing and encrypting…\n")
	sh, err := swarm.NewShare(fs.Arg(0))
	if err != nil {
		return err
	}
	ep, err := direct.NewEndpoint(swarm.ALPN)
	if err != nil {
		return err
	}
	defer ep.Close()
	srv := swarm.NewServer()
	srv.SetUploadLimit(int64(*upload * 1e6))
	ep.Handle(swarm.ALPN, srv.Handle)
	srv.Add(sh)

	var total int64
	for _, f := range sh.Index.Files {
		total += f.Size
	}
	u.event("link", map[string]any{"link": sh.Link.String()})
	u.say("Sharing %s\n", manifest.Summary(safepath.Display(sh.Index.Name), len(sh.Index.Files), total))
	u.say("Link: %s\n", sh.Link)
	u.say("Anyone with this link can read the files, and it cannot be revoked. Keep it private.\n")

	boot := *bootFlag
	if boot == "" {
		boot = os.Getenv("P2P_BOOTSTRAP")
	}
	if boot == "" {
		u.say("No --bootstrap: downloaders must be given your address with --peer: %s\n", strings.Join(ep.Candidates(""), ", "))
	} else {
		node, err := dht.New(ep.Tr, dht.Options{})
		if err != nil {
			return err
		}
		defer node.Close()
		if err := node.Bootstrap(ctx, strings.Split(boot, ",")); err != nil {
			return err
		}
		go announce(ctx, node, ep, sh.Link.Root, u, stderr)
	}
	<-ctx.Done()
	return nil
}

func cmdGet(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlags("get", stderr)
	bootFlag := fs.String("bootstrap", "", "comma-separated relay/DHT addresses to find providers")
	peers := fs.String("peer", "", "comma-separated provider addresses to use directly")
	dest := fs.String("dest", ".", "folder to save into")
	yes := fs.Bool("yes", false, "accept the files without asking")
	asJSON := fs.Bool("json", false, "print JSON events")
	seed := fs.Bool("seed", false, "keep sharing after the download finishes (needs --bootstrap)")
	upload := fs.Float64("upload-limit", 0, "with --seed, cap upload speed in MB/s (0 = unlimited)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: the link is a secret, so it is typed at the prompt or set in P2P_LINK, never on the command line", errUsage)
	}
	u := newUI(stdout, *asJSON)
	in := bufio.NewReader(stdin)
	text := strings.TrimSpace(os.Getenv("P2P_LINK"))
	if text == "" {
		u.say("Link: ")
		var err error
		if text, err = readLine(ctx, in); err != nil {
			return fmt.Errorf("no link given: %w", err)
		}
	}
	link, err := swarm.ParseLink(text)
	if err != nil {
		return err
	}
	boot := *bootFlag
	if boot == "" {
		boot = os.Getenv("P2P_BOOTSTRAP")
	}
	if boot == "" && *peers == "" {
		return fmt.Errorf("%w: pass --bootstrap (find providers through the DHT) or --peer host:port", errUsage)
	}

	ep, err := direct.NewEndpoint(swarm.ALPN)
	if err != nil {
		return err
	}
	defer ep.Close()
	srv := swarm.NewServer()
	srv.SetUploadLimit(int64(*upload * 1e6))
	ep.Handle(swarm.ALPN, srv.Handle)

	var providers [][]string
	for _, p := range strings.Split(*peers, ",") {
		if p != "" {
			providers = append(providers, []string{p})
		}
	}
	var node *dht.Node
	if boot != "" {
		if node, err = dht.New(ep.Tr, dht.Options{}); err != nil {
			return err
		}
		defer node.Close()
		if err := node.Bootstrap(ctx, strings.Split(boot, ",")); err != nil {
			return err
		}
		recs, _, err := node.Lookup(ctx, dht.ProviderKey(link.Root))
		if err != nil && len(providers) == 0 {
			return errors.New("nobody is sharing this link right now")
		}
		for _, r := range recs {
			var v struct{ Addrs []string }
			if json.Unmarshal(r.Value, &v) == nil && len(v.Addrs) > 0 {
				providers = append(providers, v.Addrs)
			}
		}
	}
	u.say("Found %d provider(s).\n", len(providers))

	bar, summary := u.progress()
	opts := swarm.Options{Dest: *dest, Confirm: u.confirm(ctx, in, *yes, "Download"), Progress: bar}
	if *seed {
		opts.Seed = srv
	}
	res, err := swarm.Download(ctx, ep.Tr, link, providers, opts)
	if err != nil {
		return err
	}
	saved := filepath.Join(*dest, res.Name)
	u.event("done", map[string]any{"bytes": res.Total, "path": saved, "chunks_from": res.FromPeers})
	u.say("%s\nverified ✓  saved to %s\n", summary(), saved)
	for addr, n := range res.FromPeers {
		u.say("  %d chunks from %s\n", n, addr)
	}
	if *seed && node != nil {
		go announce(ctx, node, ep, link.Root, u, stderr)
		<-ctx.Done()
	}
	return nil
}
