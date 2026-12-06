// Command wolverine reads the sources described in its configuration (log
// files...), parses and enriches their lines, runs the detection rules on
// them and runs the actions (email, ssh, webhook) attached to the rules that
// fire. Alerts are also written as JSON lines on stdout.
//
//	wolverine -config config/wolverine.yaml
//
// With -events FILE, every event is appended to FILE as a JSON line, after
// parsing and enrichment, which helps to check the regexp of a source.
// "-events -" writes them on stdout, mixed with the alerts.
//
// -state FILE overrides the state_file of the configuration (where the
// position of each source is saved); "-state none" disables it.
//
// -max-lifetime DURATION overrides the max_lifetime of the configuration:
// how long the data memorized by the rules and the alerts raised are kept.
//
// -log-ttl DURATION overrides the log_ttl of the configuration (default 1h):
// how old a log line can be, by its time in the log. An older line is
// discarded when read; once older, an event counted by a rule keeps only
// its time, and an alert only its last event (in memory and in the state
// file).
//
// -memory-limit PERCENT overrides the memory_limit of the configuration
// (default 60): the percentage of the memory (of the machine, or of the
// cgroup if lower) wolverine may use. Above it, the least recently
// memorized log lines, then events and alerts, are forgotten. 0: no limit.
//
// -http ADDR overrides the http.listen of the configuration: the address of
// the embedded web server (REST API and dashboard); "-http none" disables
// it. When it runs, wolverine keeps serving after reading sources that are
// not followed, until it is stopped.
//
// -alerts FILE appends the alerts to FILE instead of writing them on stdout.
//
// -pid-file FILE writes the process id to FILE, for the reload and
// logrotate commands.
//
// -v describes the configuration and what wolverine is doing on stderr;
// -v -v (or -vv) adds debugging details.
//
// Signals:
//
//   - SIGHUP reloads the configuration: it is read and checked, then, if it
//     is valid, wolverine continues with it from where it was (positions of
//     the sources, events counted, alerts, undos planned, counters). An
//     invalid configuration is logged and the current one kept.
//   - SIGUSR1 rotates the files written: the -events and -alerts files and
//     those of the file actions are saved as FILE.YYYYMMDD-HHMMSS and new
//     ones started. A file logrotate already renamed is only reopened.
//   - SIGINT, SIGTERM stop wolverine cleanly.
//
// The commands send them to the wolverine whose pid is in the pid file
// (default /run/wolverine/wolverine.pid):
//
//	wolverine reload [-pid-file FILE]
//	wolverine logrotate [-pid-file FILE]
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"wolverine/internal/action"
	"wolverine/internal/config"
	"wolverine/internal/engine"
	"wolverine/internal/logfile"
	"wolverine/internal/stats"
	"wolverine/internal/verbose"
	"wolverine/internal/web"
)

// defaultPidFile is the pid file the commands read by default: the one the
// systemd service writes.
const defaultPidFile = "/run/wolverine/wolverine.pid"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "reload":
			os.Exit(command(os.Args[1], syscall.SIGHUP, "SIGHUP", os.Args[2:]))
		case "logrotate":
			os.Exit(command(os.Args[1], syscall.SIGUSR1, "SIGUSR1", os.Args[2:]))
		}
	}

	configPath := flag.String("config", "config/wolverine.yaml", "configuration file")
	flag.Var(verbose.Flag{Step: 1}, "v", "verbose: describe the configuration and the activity (repeat for debug details)")
	flag.Var(verbose.Flag{Step: 2}, "vv", "same as -v -v")
	statePath := flag.String("state", "", "state `file` where the position of each source is saved, overriding state_file (\"none\": do not save positions)")
	eventsPath := flag.String("events", "", "append every parsed event as a JSON line to this `file` (\"-\": stdout)")
	alertsPath := flag.String("alerts", "", "append the alerts as JSON lines to this `file` instead of stdout")
	pidFile := flag.String("pid-file", "", "write the process id to this `file`, for the reload and logrotate commands")
	detailedEvents := flag.Bool("detailed-events", false, "include in the alerts written to stdout the events (log lines) that raised them")
	maxLifetime := flag.Duration("max-lifetime", 0, "how long the data memorized by the rules (events counted, suppressions) and the alerts raised are kept, e.g. 12h, overriding max_lifetime (default 24h)")
	logTTL := flag.Duration("log-ttl", 0, "how old a log line can be, by its time in the log, e.g. 30m, overriding log_ttl (default 1h): older lines are discarded when read; once older, an event counted keeps only its time and an alert its last event")
	memoryLimit := flag.Int("memory-limit", -1, "`percentage` of the memory (of the machine, or of the cgroup if lower) wolverine may use, overriding memory_limit (default 60); above it, the oldest log lines, then events and alerts, are forgotten. 0: no limit")
	httpAddr := flag.String("http", "", "`address` of the web server (REST API and dashboard), e.g. 127.0.0.1:8080, overriding http.listen (\"none\": no web server)")
	minimalEvents := flag.Bool("minimal-events", false, "include in the alerts written to stdout the last event (log line) that raised them")
	flag.Usage = func() {
		out := flag.CommandLine.Output()
		fmt.Fprintf(out, "Usage:\n  wolverine [options]\n  wolverine reload [-pid-file FILE]      reload the configuration of a running wolverine (SIGHUP)\n  wolverine logrotate [-pid-file FILE]   rotate its -events, -alerts and file action files (SIGUSR1)\n\nOptions:\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "wolverine: unexpected argument %q\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2)
	}

	log.SetFlags(0)
	log.SetPrefix("wolverine: ")

	alertEvents := engine.NoAlertEvents
	switch {
	case *detailedEvents && *minimalEvents:
		log.Fatal("-detailed-events and -minimal-events cannot be used together")
	case *detailedEvents:
		alertEvents = engine.AllAlertEvents
	case *minimalEvents:
		alertEvents = engine.LastAlertEvent
	}
	if *maxLifetime < 0 {
		log.Fatal("-max-lifetime must be a positive duration")
	}
	if *logTTL < 0 {
		log.Fatal("-log-ttl must be a positive duration")
	}
	if *memoryLimit > 100 || *memoryLimit < -1 {
		log.Fatal("-memory-limit: a percentage, from 0 (no limit) to 100")
	}

	// load reads the configuration and applies the options that override
	// it: at startup and on each reload.
	load := func() (*config.Config, error) {
		cfg, err := config.Load(*configPath)
		if err != nil {
			return nil, err
		}
		if *maxLifetime > 0 {
			cfg.MaxLifetime = *maxLifetime
		}
		if *logTTL > 0 {
			cfg.LogTTL = *logTTL
		}
		if *memoryLimit >= 0 {
			cfg.MemoryLimit = memoryLimit
		}
		switch *httpAddr {
		case "":
		case "none":
			cfg.HTTP.Listen = ""
		default:
			cfg.HTTP.Listen = *httpAddr
		}
		switch *statePath {
		case "":
		case "none":
			cfg.StateFile = ""
		default:
			cfg.StateFile = *statePath
		}
		return cfg, nil
	}

	if abs, err := filepath.Abs(*configPath); err == nil {
		verbose.Infof("configuration file: %s", abs)
	}
	cfg, err := load()
	if err != nil {
		log.Fatal(err)
	}
	eng, err := engine.New(cfg)
	if err != nil {
		log.Fatalf("%s: %v", *configPath, err)
	}

	// The files rotated on SIGUSR1.
	var rotated []*logfile.File
	var alerts io.Writer = os.Stdout
	if *alertsPath != "" && *alertsPath != "-" {
		f, err := logfile.Open(*alertsPath, 0o640)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		alerts = f
		rotated = append(rotated, f)
		verbose.Infof("alerts appended to %s", *alertsPath)
	}
	var events io.Writer
	switch *eventsPath {
	case "":
	case "-":
		events = os.Stdout
		verbose.Infof("events written to stdout")
	default:
		f, err := logfile.Open(*eventsPath, 0o600)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		events = f
		rotated = append(rotated, f)
		verbose.Infof("events appended to %s", *eventsPath)
	}
	setup := func(e *engine.Engine) {
		e.Alerts = alerts
		e.AlertEvents = alertEvents
		if events != nil {
			e.Events = events
		}
	}
	setup(eng)

	if *pidFile != "" {
		if err := writePidFile(*pidFile); err != nil {
			log.Fatal(err)
		}
		defer removePidFile(*pidFile)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGHUP, syscall.SIGUSR1)
	defer signal.Stop(sigs)

	// The web server always serves the current engine.
	backend := &current{}
	backend.e.Store(eng)
	var srv *web.Server
	startWeb := func(h config.HTTP) error {
		if h.Listen == "" {
			return nil
		}
		s, err := web.New(backend, h)
		if err != nil {
			return err
		}
		if err := s.Start(); err != nil {
			return err
		}
		srv = s
		return nil
	}
	stopWeb := func() {
		if srv == nil {
			return
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("http: %v", err)
		}
		cancel()
		srv = nil
	}
	if err := startWeb(cfg.HTTP); err != nil {
		log.Fatalf("%s: %v", *configPath, err)
	}
	defer stopWeb()

	// run starts the engine; done gets the error of its Run.
	var cancelRun context.CancelFunc
	var done chan error
	run := func(e *engine.Engine) {
		var runCtx context.Context
		runCtx, cancelRun = context.WithCancel(ctx)
		done = make(chan error, 1)
		go func() { done <- e.Run(runCtx) }()
	}
	run(eng)

	reload := func() {
		log.Printf("reloading the configuration %s", *configPath)
		next, err := load()
		if err == nil {
			err = engine.Check(next)
		}
		if err != nil {
			log.Printf("reload: %s: %v (the current configuration is kept)", *configPath, err)
			return
		}
		// Stop the current engine: it runs the actions queued and keeps
		// its state for the next one.
		eng.Handoff()
		cancelRun()
		if done != nil {
			if err := <-done; err != nil {
				log.Printf("reload: %v", err)
			}
		}
		e, err := engine.Reload(next, eng)
		if err != nil {
			log.Printf("reload: %s: %v (the current configuration is kept)", *configPath, err)
			if e, err = engine.Reload(cfg, eng); err != nil {
				log.Fatalf("reload: the current configuration cannot be restarted: %v", err)
			}
			next = cfg
		}
		setup(e)
		backend.e.Store(e)
		if next.HTTP != cfg.HTTP {
			stopWeb()
			if err := startWeb(next.HTTP); err != nil {
				log.Printf("reload: %v (no web server)", err)
			}
		}
		eng, cfg = e, next
		run(eng)
		log.Printf("configuration reloaded")
	}

	rotate := func() {
		suffix := logfile.Suffix(time.Now())
		var saved []string
		for _, f := range rotated {
			name, err := f.Rotate(suffix)
			if err != nil {
				log.Printf("logrotate: %s: %v", f.Path(), err)
			}
			if name != "" {
				saved = append(saved, name)
			}
		}
		names, err := eng.RotateFiles(suffix)
		if err != nil {
			log.Printf("logrotate: %v", err)
		}
		saved = append(saved, names...)
		if len(saved) == 0 {
			log.Printf("logrotate: no file to save (files reopened)")
			return
		}
		log.Printf("logrotate: saved %s", strings.Join(saved, ", "))
	}

	var runErr error
loop:
	for {
		select {
		case <-ctx.Done():
			cancelRun()
			if done != nil {
				runErr = <-done
			}
			break loop
		case err := <-done:
			done = nil
			if err != nil || srv == nil {
				runErr = err
				break loop
			}
			// The sources are read: keep showing the results.
			log.Printf("all sources read; the web server on http://%s/ keeps running until wolverine is stopped (Ctrl-C)", srv.Addr())
		case sig := <-sigs:
			if sig == syscall.SIGHUP {
				reload()
			} else {
				rotate()
			}
		}
	}
	if runErr != nil {
		stopWeb()
		log.Fatal(runErr)
	}
}

// current is the engine the web server shows: the one running, replaced on
// a reload.
type current struct {
	e atomic.Pointer[engine.Engine]
}

func (c *current) Info() engine.Info                     { return c.e.Load().Info() }
func (c *current) Stats() *stats.Store                   { return c.e.Load().Stats() }
func (c *current) AlertRecords() []engine.AlertRecord    { return c.e.Load().AlertRecords() }
func (c *current) PendingUndos() []action.Pending        { return c.e.Load().PendingUndos() }
func (c *current) Watch() (<-chan engine.Notice, func()) { return c.e.Load().Watch() }

// writePidFile writes the process id to path, creating its directory.
func writePidFile(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("pid file: %w", err)
	}
	if err := os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644); err != nil {
		return fmt.Errorf("pid file: %w", err)
	}
	return nil
}

// removePidFile removes the pid file if it still holds our pid.
func removePidFile(path string) {
	if pid, err := readPid(path); err == nil && pid == os.Getpid() {
		os.Remove(path)
	}
}

func readPid(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("%s: not a process id: %q", path, strings.TrimSpace(string(b)))
	}
	return pid, nil
}

// command sends sig to the running wolverine (wolverine reload, wolverine
// logrotate) and returns the exit status.
func command(name string, sig syscall.Signal, sigName string, args []string) int {
	fs := flag.NewFlagSet("wolverine "+name, flag.ContinueOnError)
	pidFile := fs.String("pid-file", defaultPidFile, "pid `file` of the running wolverine (its -pid-file)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "wolverine %s: unexpected argument %q\n", name, fs.Arg(0))
		return 2
	}
	pid, err := readPid(*pidFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "wolverine %s: %v (is wolverine running with -pid-file %s?)\n", name, err, *pidFile)
		return 1
	}
	// A stale pid file may name another program now.
	if comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil && strings.TrimSpace(string(comm)) != "wolverine" {
		fmt.Fprintf(os.Stderr, "wolverine %s: process %d (%s) is not wolverine: stale pid file %s?\n", name, pid, strings.TrimSpace(string(comm)), *pidFile)
		return 1
	}
	if err := syscall.Kill(pid, sig); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			fmt.Fprintf(os.Stderr, "wolverine %s: no process %d: wolverine is not running (stale pid file %s)\n", name, pid, *pidFile)
		} else {
			fmt.Fprintf(os.Stderr, "wolverine %s: process %d: %v\n", name, pid, err)
		}
		return 1
	}
	fmt.Printf("wolverine %s: %s sent to process %d; see its log for the result\n", name, sigName, pid)
	return 0
}
