package devicesessions

import (
	"context"
	"flag"
	"strconv"

	"go.laravel.com/console"
)

// Prune is the device-sessions:prune command. It deletes the devices revoked
// longer ago than the retention window, with their remember tokens. The
// package doesn't schedule it: add it to your application's schedule, such
// as daily.
type Prune struct {
	sessions *DeviceSessions
	days     days
}

// Name returns device-sessions:prune.
func (*Prune) Name() string { return "device-sessions:prune" }

// Description returns the command's summary.
func (*Prune) Description() string {
	return "Delete user devices revoked longer than the retention window, with their remember tokens"
}

// Flags declares --days.
func (p *Prune) Flags(flags *flag.FlagSet) {
	p.days = days{}
	flags.Var(&p.days, "days", "Retention period in days for revoked devices (defaults to PruneRetentionDays)")
}

// Run prunes the devices and reports how many it deleted.
func (p *Prune) Run(ctx context.Context, c *console.Console) error {
	retention := p.sessions.cfg.PruneRetentionDays
	if p.days.set {
		retention = p.days.n
	}
	retention = max(retention, 1)

	deleted, err := p.sessions.Prune(ctx, retention)
	if err != nil {
		return err
	}
	c.Infof("Pruned %d revoked devices older than %d days.", deleted, retention)

	return nil
}

// days is the --days option, which tells an absent option from a given one.
type days struct {
	set bool
	n   int
}

func (d *days) String() string {
	if d == nil || !d.set {
		return ""
	}

	return strconv.Itoa(d.n)
}

func (d *days) Set(value string) error {
	n, err := strconv.Atoi(value)
	if err != nil {
		return err
	}
	d.set, d.n = true, n

	return nil
}
