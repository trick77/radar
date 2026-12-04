package enroll

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/trick77/radar/internal/store"
)

const usage = `usage: radar host <verb>
  add <name>    enrol a host and print its agent token
  list          list the hosts
  rm <name>     remove a host and what its agent reported
  token <name>  give a host a new agent token; the old one stops working`

// Run executes one `radar host` verb. args is what follows "host" on the command line.
func Run(ctx context.Context, st *store.Store, args []string, out io.Writer, now time.Time) error {
	if len(args) == 0 {
		return usageErr("no verb")
	}
	verb, rest := args[0], args[1:]
	switch verb {
	case "list":
		if len(rest) != 0 {
			return usageErr("list takes no argument")
		}
		return list(ctx, st, out)
	case "add", "rm", "token":
		if len(rest) != 1 {
			return usageErr(verb + " takes one host name")
		}
	default:
		return usageErr(fmt.Sprintf("unknown verb %q", verb))
	}
	name := rest[0]
	var err error
	switch verb {
	case "add":
		err = add(ctx, st, name, out, now)
	case "rm":
		// The running server recomputes the versions in use itself, so it notices the removal and acts on it.
		if err = st.DeleteHost(ctx, name); err == nil {
			_, err = fmt.Fprintf(out, "removed %s\nits versions stop counting within a minute "+
				"(at the next start if the server is down)\n", name)
		}
	case "token":
		err = rekey(ctx, st, name, out)
	}
	if errors.Is(err, store.ErrNoHost) {
		return fmt.Errorf("no host %s", name)
	}
	return err
}

func usageErr(msg string) error {
	return fmt.Errorf("%s\n%s", msg, usage)
}

func add(ctx context.Context, st *store.Store, name string, out io.Writer, now time.Time) error {
	if !ValidName(name) {
		return fmt.Errorf("invalid host name %q: lowercase letters, digits, dots and dashes, at most 63, "+
			"starting with a letter or digit", name)
	}
	plain, hash, err := Mint()
	if err != nil {
		return err
	}
	if _, err := st.AddHost(ctx, name, hash, now); err != nil {
		if errors.Is(err, store.ErrHostExists) {
			return fmt.Errorf("host %s exists (radar host token %s gives it a new token)", name, name)
		}
		return err
	}
	return printToken(out, plain)
}

func rekey(ctx context.Context, st *store.Store, name string, out io.Writer) error {
	plain, hash, err := Mint()
	if err != nil {
		return err
	}
	if err := st.SetHostToken(ctx, name, hash); err != nil {
		return err
	}
	return printToken(out, plain)
}

func printToken(out io.Writer, plain string) error {
	_, err := fmt.Fprintf(out, "%s\nThis token is shown once: put it into the agent's AGENT_TOKEN.\n", plain)
	return err
}

func list(ctx context.Context, st *store.Store, out io.Writer) error {
	hosts, err := st.Hosts(ctx)
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		_, err := fmt.Fprintln(out, "no hosts")
		return err
	}
	var buf bytes.Buffer
	tw := tabwriter.NewWriter(&buf, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAME\tLAST SEEN\tAGENT\tOS")
	for _, h := range hosts {
		seen := "never"
		if h.LastSeen != nil {
			seen = h.LastSeen.UTC().Format(time.RFC3339)
		}
		osName := strings.TrimSpace(h.OSID + " " + h.OSVersion)
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", h.Name, seen, h.AgentVersion, osName)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	// A host that never reported leaves its last cells empty: no padding after them.
	for line := range strings.Lines(buf.String()) {
		if _, err := fmt.Fprintln(out, strings.TrimRight(line, " \n")); err != nil {
			return err
		}
	}
	return nil
}
