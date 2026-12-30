// Package mounts reports mounts that hide persistence from a disk walk.
//
// Site_class emitted by this module:
//
//   - mount.shadow   one record per mount point that covers a persistence
//     directory (/etc/cron.d, /etc/systemd/system, ...) or a /proc/<pid>
//     directory.
//
// Every other module reads through the mount, so an empty tmpfs over
// /etc/cron.d makes the implant below it vanish from the output with no
// record left to tag. The mount itself is the evidence. The covered files
// are not read: that would need an unmount or a second mount of the
// filesystem, and the agent changes nothing on the host.
package mounts

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/jarmidaw/linpersist/internal/core"
)

const (
	siteClass  = "mount.shadow"
	mitreBinds = "T1564.013" // Hide Artifacts: Bind Mounts
)

// persistenceDirs are directories that are not mount points on an ordinary
// host. Broader ones (/etc, /usr, /home, /var) are left out: there a mount
// is a legitimate partition, image overlay or sandbox.
var persistenceDirs = []string{
	"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
	"/var/spool/cron", "/var/spool/at", "/var/spool/incron", "/etc/incron.d",
	"/etc/systemd", "/usr/lib/systemd", "/lib/systemd", "/usr/local/lib/systemd",
	"/etc/init.d", "/etc/rc.d", "/etc/rc0.d", "/etc/rc1.d", "/etc/rc2.d", "/etc/rc3.d",
	"/etc/rc4.d", "/etc/rc5.d", "/etc/rc6.d", "/etc/rcS.d",
	"/etc/pam.d", "/usr/lib/pam.d", "/etc/sudoers.d", "/etc/polkit-1",
	"/etc/profile.d", "/etc/update-motd.d", "/etc/environment.d",
	"/etc/udev", "/usr/lib/udev", "/lib/udev",
	"/etc/modprobe.d", "/etc/modules-load.d", "/etc/ld.so.conf.d", "/etc/tmpfiles.d",
	"/etc/ssh", "/root/.ssh", "/root/.config/systemd",
	"/etc/xdg/autostart", "/etc/dbus-1", "/etc/NetworkManager", "/etc/logrotate.d", "/etc/xinetd.d",
}

var (
	homeDirRE = regexp.MustCompile(`^/home/[^/]+/(\.ssh|\.config/systemd|\.config/autostart)(/|$)`)
	procPidRE = regexp.MustCompile(`^/proc/[0-9]+(/|$)`)
)

// Options configures a Module.
type Options struct {
	// MountInfo is the file to parse; default /proc/self/mountinfo.
	MountInfo string
	// IsDir tells directory mounts from single-file ones, which the
	// mount_shadows_path signal covers. Nil asks the filesystem.
	IsDir func(string) bool
}

// Module implements core.Module.
type Module struct{ opts Options }

// New returns a Module with defaults filled in.
func New(opts Options) *Module {
	if opts.MountInfo == "" {
		opts.MountInfo = "/proc/self/mountinfo"
	}
	if opts.IsDir == nil {
		opts.IsDir = func(p string) bool {
			info, err := os.Stat(p)
			return err == nil && info.IsDir()
		}
	}
	return &Module{opts: opts}
}

var _ core.Module = (*Module)(nil)

// Name returns "mounts".
func (m *Module) Name() string { return "mounts" }

// SiteClasses returns the site_class values this module emits.
func (m *Module) SiteClasses() []string { return []string{siteClass} }

// Collect emits one record per suspicious mount point.
func (m *Module) Collect(ctx context.Context, emit func(core.Record)) error {
	f, err := os.Open(m.opts.MountInfo)
	if err != nil {
		return fmt.Errorf("mountinfo: %w", err)
	}
	defer f.Close()
	mounts, err := core.ParseMountInfo(f)
	if err != nil {
		return fmt.Errorf("mountinfo: %w", err)
	}
	top := map[string]core.Mount{} // the last mount on a point is the visible one
	for _, mt := range mounts {
		top[mt.Point] = mt
	}
	points := make([]string, 0, len(top))
	for p := range top {
		points = append(points, p)
	}
	sort.Strings(points)
	for _, p := range points {
		if err := ctx.Err(); err != nil {
			return err
		}
		signal := classify(p)
		if signal == "" || (signal == core.SignalPersistenceDirMounted && !m.opts.IsDir(p)) {
			continue
		}
		mt := top[p]
		text := fmt.Sprintf("%s on %s type %s (root %s)", mt.Source, p, mt.FSType, mt.Root)
		// PIDs differ on every host and boot; keep them out of the stacking key.
		norm := procPidRE.ReplaceAllString(p, "/proc/<pid>$1") + "\x00" + mt.FSType
		emit(core.Record{
			Module:            m.Name(),
			SiteClass:         siteClass,
			MITRE:             []string{mitreBinds},
			Locus:             p,
			ContentSHA256:     core.HashHexString(text),
			ContentNormSHA256: core.HashHexString(norm),
			ContentSnippet:    text,
			Signals:           []string{signal},
		})
	}
	return nil
}

func classify(point string) string {
	if procPidRE.MatchString(point) {
		return core.SignalProcPidMounted
	}
	if homeDirRE.MatchString(point) {
		return core.SignalPersistenceDirMounted
	}
	for _, d := range persistenceDirs {
		if point == d || strings.HasPrefix(point, d+"/") {
			return core.SignalPersistenceDirMounted
		}
	}
	return ""
}
