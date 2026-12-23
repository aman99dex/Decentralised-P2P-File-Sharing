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
	"strings"
	"time"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/dht"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/direct"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/safepath"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/swarm"
)

// announce keeps a signed provider record for root in the DHT fresh (records live 10 minutes)
// until ctx ends. The record lists the addresses downloaders can dial.
func announce(ctx context.Context, node *dht.Node, ep *direct.Endpoint, root [32]byte, stderr io.Writer) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	for seq := uint64(1); ctx.Err() == nil; seq++ {
		val, _ := json.Marshal(map[string][]string{"addrs": ep.Candidates(node.Observed())})
		rec := dht.NewRecord(priv, dht.ProviderKey(root), val, seq, dht.MaxTTL)
		if _, err := node.Publish(ctx, rec); err != nil {
			fmt.Fprintf(stderr, "could not announce to the DHT: %v\n", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(dht.MaxTTL * 4 / 5):
		}
	}
}

func cmdShare(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := newFlags("share", stderr)
	bootFlag := fs.String("bootstrap", "", "comma-separated relay/DHT addresses, to announce this share")
	upload := fs.Float64("upload-limit", 0, "cap upload speed in MB/s (0 = unlimited)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("%w: want exactly one path to share", errUsage)
	}
	fmt.Fprintln(stdout, "Hashing and encrypting…")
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
	fmt.Fprintf(stdout, "Sharing %s\n", manifest.Summary(safepath.Display(sh.Index.Name), len(sh.Index.Files), total))
	fmt.Fprintf(stdout, "Link: %s\n", sh.Link)
	fmt.Fprintln(stdout, "Anyone with this link can read the files, and it cannot be revoked. Keep it private.")

	boot := *bootFlag
	if boot == "" {
		boot = os.Getenv("P2P_BOOTSTRAP")
	}
	if boot == "" {
		fmt.Fprintf(stdout, "No --bootstrap: downloaders must be given your address with --peer: %s\n", strings.Join(ep.Candidates(""), ", "))
	} else {
		node, err := dht.New(ep.Tr, dht.Options{})
		if err != nil {
			return err
		}
		defer node.Close()
		if err := node.Bootstrap(ctx, strings.Split(boot, ",")); err != nil {
			return err
		}
		go announce(ctx, node, ep, sh.Link.Root, stderr)
		fmt.Fprintf(stdout, "Announced to the DHT as %s. Seeding; press Ctrl-C to stop.\n", strings.Join(ep.Candidates(node.Observed()), ", "))
	}
	<-ctx.Done()
	return nil
}

func cmdGet(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlags("get", stderr)
	bootFlag := fs.String("bootstrap", "", "comma-separated relay/DHT addresses to find providers")
	peers := fs.String("peer", "", "comma-separated provider addresses to use directly")
	dest := fs.String("dest", ".", "folder to save into")
	seed := fs.Bool("seed", false, "keep sharing after the download finishes (needs --bootstrap)")
	upload := fs.Float64("upload-limit", 0, "with --seed, cap upload speed in MB/s (0 = unlimited)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: the link is a secret, so it is typed at the prompt or set in P2P_LINK, never on the command line", errUsage)
	}
	in := bufio.NewReader(stdin)
	text := strings.TrimSpace(os.Getenv("P2P_LINK"))
	if text == "" {
		fmt.Fprint(stdout, "Link: ")
		var err error
		if text, err = readLine(in); err != nil {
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
	fmt.Fprintf(stdout, "Found %d provider(s).\n", len(providers))

	bar := newProgress(stdout)
	opts := swarm.Options{
		Dest: *dest,
		Confirm: func(name string, files int, total int64) bool {
			fmt.Fprintf(stdout, "Download %s? [y/N] ", manifest.Summary(name, files, total))
			a, _ := readLine(in)
			return strings.EqualFold(a, "y") || strings.EqualFold(a, "yes")
		},
		Progress: bar,
	}
	if *seed {
		opts.Seed = srv
	}
	res, err := swarm.Download(ctx, ep.Tr, link, providers, opts)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "\nverified ✓  saved to %s\n", *dest+string(os.PathSeparator)+res.Name)
	for addr, n := range res.FromPeers {
		fmt.Fprintf(stdout, "  %d chunks from %s\n", n, addr)
	}
	if *seed && node != nil {
		go announce(ctx, node, ep, link.Root, stderr)
		fmt.Fprintln(stdout, "Seeding; press Ctrl-C to stop.")
		<-ctx.Done()
	}
	return nil
}
