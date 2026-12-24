package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/manifest"
	"github.com/aman99dex/Decentralised-P2P-File-Sharing/internal/qtls"
)

// ui writes either text for a person or, with --json, one JSON object per line for a script.
type ui struct {
	w    io.Writer
	json bool
	tty  bool // redraw the progress line in place
}

func newUI(w io.Writer, asJSON bool) *ui {
	u := &ui{w: w, json: asJSON}
	if f, ok := w.(*os.File); ok {
		if st, err := f.Stat(); err == nil {
			u.tty = st.Mode()&os.ModeCharDevice != 0
		}
	}
	return u
}

// say prints text for a person; event prints the same fact for a script.
func (u *ui) say(format string, a ...any) {
	if !u.json {
		fmt.Fprintf(u.w, format, a...)
	}
}

func (u *ui) event(kind string, fields map[string]any) {
	if u.json {
		if fields == nil {
			fields = map[string]any{}
		}
		fields["event"] = kind
		b, _ := json.Marshal(fields) // strings and numbers only: cannot fail
		fmt.Fprintf(u.w, "%s\n", b)
	}
}

// progress returns a callback for running byte counts, and a summary for the end. Speed counts
// only bytes moved in this run: a resumed transfer starts with part of the total already done,
// and the clock starts at the first call, after the user has answered the prompt.
func (u *ui) progress() (update func(done, total int64), summary func() string) {
	var start, last, winAt time.Time
	var first, now, winBytes int64
	var speed float64 // smoothed bytes per second
	update = func(done, total int64) {
		t := time.Now()
		now = done
		if start.IsZero() {
			start, winAt, first, winBytes = t, t, done, done
		}
		every := 100 * time.Millisecond
		if u.json || !u.tty {
			every = 200 * time.Millisecond
		}
		if done < total && t.Sub(last) < every {
			return
		}
		last = t
		if dt := t.Sub(winAt).Seconds(); dt >= 0.5 {
			s := float64(done-winBytes) / dt
			if speed == 0 {
				speed = s
			}
			speed = 0.7*speed + 0.3*s
			winAt, winBytes = t, done
		}
		eta := ""
		if speed > 0 && done < total {
			eta = "  " + (time.Duration(float64(total-done)/speed) * time.Second).String() + " left"
		}
		u.event("progress", map[string]any{"done": done, "total": total, "bytes_per_sec": int64(speed)})
		if !u.tty {
			return
		}
		pct := int64(100)
		if total > 0 {
			pct = done * 100 / total
		}
		const width = 28
		fill := int(width * pct / 100)
		u.say("\r▕%s%s▏ %3d%%  %s / %s  %s/s%s\x1b[K", strings.Repeat("█", fill), strings.Repeat(" ", width-fill),
			pct, manifest.HumanBytes(done), manifest.HumanBytes(total), manifest.HumanBytes(int64(speed)), eta)
	}
	summary = func() string {
		el := time.Since(start)
		moved := now - first
		s := fmt.Sprintf("%s in %.1f s", manifest.HumanBytes(moved), el.Seconds())
		if el > 0 && moved > 0 {
			s += fmt.Sprintf(" (%s/s)", manifest.HumanBytes(int64(float64(moved)/el.Seconds())))
		}
		if first > 0 {
			s += fmt.Sprintf(", %s kept from an earlier run", manifest.HumanBytes(first))
		}
		if u.tty {
			s = "\n" + s
		}
		return s
	}
	return update, summary
}

// readLine reads one line, giving up when ctx ends: a prompt must not swallow Ctrl-C.
func readLine(ctx context.Context, r *bufio.Reader) (string, error) {
	type res struct {
		s   string
		err error
	}
	ch := make(chan res, 1)
	go func() { s, err := r.ReadString('\n'); ch <- res{s, err} }()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case v := <-ch:
		if v.err != nil && (!errors.Is(v.err, io.EOF) || v.s == "") {
			return "", v.err
		}
		return strings.TrimSpace(v.s), nil
	}
}

func (u *ui) confirm(ctx context.Context, in *bufio.Reader, always bool, verb string) func(string, int, int64) bool {
	return func(name string, files int, total int64) bool {
		u.event("offer", map[string]any{"name": name, "files": files, "bytes": total})
		u.say("%s %s? [y/N] ", verb, manifest.Summary(name, files, total))
		if always {
			u.say("y (--yes)\n")
			return true
		}
		a, _ := readLine(ctx, in)
		return strings.EqualFold(a, "y") || strings.EqualFold(a, "yes")
	}
}

// explain turns transport errors into something a user can act on.
func explain(ctx context.Context, err error) string {
	var app *quic.ApplicationError
	var str *quic.StreamError
	var idle *quic.IdleTimeoutError
	switch {
	case ctx.Err() != nil:
		return "interrupted. Files received so far are kept as *.p2ppart; the next attempt resumes from them"
	case errors.As(err, &app) && app.Remote && app.ErrorCode == qtls.CodeInterrupted:
		return "the other side stopped the transfer"
	case errors.As(err, &app) && app.Remote && app.ErrorMessage != "":
		return "the other side closed the connection: " + app.ErrorMessage
	case errors.As(err, &str) && str.Remote:
		return "the other side disconnected"
	case errors.As(err, &idle):
		return "no answer: the connection timed out"
	case errors.Is(err, os.ErrDeadlineExceeded):
		return "the other side stopped responding"
	}
	return err.Error()
}
