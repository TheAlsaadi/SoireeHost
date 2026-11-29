//go:build windows

// Command toast is the throwaway spike ADR-0014 asks for before notifications
// are built: Windows toasts from an unpackaged program with no new dependency,
// and the click back. Result (ADR-0014 section 6a): clicks need a Start menu
// shortcut and a COM activator served while the program runs (-shortcut
// -activator). It is not part of the app or of any build of it.
//
//	go run ./build/spikes/toast                 show two toasts, wait for clicks
//	go run ./build/spikes/toast -unregistered   the same without the registry key
//	go run ./build/spikes/toast -shortcut       with a Start menu shortcut as well
//	go run ./build/spikes/toast -activator      with an in-process COM activator
//	go run ./build/spikes/toast -cleanup        remove whatever a run left behind
//	                                            (add the same variant flags)
//
// Everything it writes is under HKCU and removed when it ends. It needs no
// administrator rights.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The spike has its own identity, never the product's
// (TheAlsaadi.SoireeHost, which only setup may write). Each variant uses its
// own, so that nothing Windows remembers about one can change another's result.
var appID, identityKey, settingsKey string

// activatorCLSID is set in the variants with -activator.
var activatorCLSID *windows.GUID

const parentKey = `Software\Classes\AppUserModelId`

func useIdentity(unregistered, shortcut, activator bool) {
	appID = "TheAlsaadi.SoireeHost.ToastSpike"
	if unregistered {
		appID += ".Unregistered"
	}
	if shortcut {
		appID += ".Shortcut"
	}
	if activator {
		appID += ".Activator"
		c := guid("6E1C7B52-3D0A-4F7E-9A41-0C5B2D8E7A10")
		if shortcut {
			c.Data4[7]++
		}
		activatorCLSID = &c
	}
	identityKey = parentKey + `\` + appID
	// Windows itself creates this one for a program that notified.
	settingsKey = `Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\` + appID
}

func main() {
	wait := flag.Duration("wait", 10*time.Minute, "how long to wait for clicks")
	unregistered := flag.Bool("unregistered", false, "do not write the identity key")
	cleanupOnly := flag.Bool("cleanup", false, "only remove what a run left behind")
	shortcut := flag.Bool("shortcut", false, "also create a Start menu shortcut with the identity")
	countOnly := flag.Bool("count", false, "only print how many toasts a running spike has in Notification Center")
	activator := flag.Bool("activator", false, "name an activator in the identity and serve it while running")
	label := flag.String("label", "Spike", "first word of each toast title")
	onlyA := flag.Bool("one", false, "show only the toast whose text is to be clicked")
	logPath := flag.String("log", "", "also append the output to this file")
	flag.Parse()

	useIdentity(*unregistered, *shortcut, *activator)
	titles = options{label: *label, onlyA: *onlyA}

	var out io.Writer = os.Stdout
	if *logPath != "" {
		f, err := os.OpenFile(*logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer func() { _ = f.Close() }()
		out = io.MultiWriter(f, os.Stdout)
	}
	say := func(s string) { _, _ = fmt.Fprintln(out, time.Now().Format("15:04:05"), s) }

	if err := run(*wait, *unregistered, *shortcut, *cleanupOnly, *countOnly, say); err != nil {
		say("error: " + err.Error())
		os.Exit(1) //nolint:gocritic // exitAfterDefer: the log file is unbuffered
	}
}

// options shape what a run shows.
type options struct {
	label string
	onlyA bool
}

var titles options

func run(wait time.Duration, unregistered, shortcut, cleanupOnly, countOnly bool, say func(string)) (err error) {
	// One thread holds the multithreaded apartment; events arrive on others.
	runtime.LockOSThread()
	if err := roInitialize(); err != nil {
		return fmt.Errorf("RoInitialize: %w", err)
	}
	n, err := open(appID)
	if err != nil {
		return err
	}
	if countOnly {
		c, err := n.count()
		say(fmt.Sprintf("Notification Center holds %d", c))
		return err
	}
	if cleanupOnly {
		return cleanup(n, shortcut, false, say)
	}

	hadParent := keyExists(parentKey)
	defer func() { err = errors.Join(err, cleanup(n, shortcut, !hadParent, say)) }()
	if !unregistered {
		if err := register(); err != nil {
			return err
		}
		say(`wrote HKCU\` + identityKey)
	}
	if shortcut {
		path, err := shortcutPath()
		if err != nil {
			return err
		}
		if err := createShortcut(path, appID, activatorCLSID); err != nil {
			return err
		}
		say("wrote " + path)
		time.Sleep(5 * time.Second) // the shell takes a moment to index it
	}
	if err := setProcessAppID(appID); err != nil {
		return fmt.Errorf("SetCurrentProcessExplicitAppUserModelID: %w", err)
	}
	say("notifier setting: " + n.setting())

	events := make(chan string, 32)
	report := func(s string) { events <- s }
	if activatorCLSID != nil {
		err := serveActivator(*activatorCLSID, func(argument string) {
			report(fmt.Sprintf("ACTIVATED via=activator argument=%q", argument))
		})
		if err != nil {
			return err
		}
		say("serving activator " + activatorCLSID.String())
	}
	show := func(tag string, title, line string, actions ...action) (*object, error) {
		doc, err := buildXML("screen=sites;site="+tag, []string{title, line}, actions...)
		if err != nil {
			return nil, err
		}
		say("show " + tag + ": " + doc)
		return n.show(tag, doc, report)
	}
	counted := func(label string) {
		time.Sleep(2 * time.Second)
		c, err := n.count()
		say(fmt.Sprintf("%s: Notification Center holds %d (error: %v)", label, c, err))
	}

	var keep []*object
	list := []struct {
		tag, title, line string
		actions          []action
	}{
		{"spike-a", titles.label + " A: click this text", "SoiréeHost toast test <not markup> & more", nil},
		{"spike-b", titles.label + " B: press the button", "SoiréeHost toast test", []action{{Content: "Open settings", Arguments: "screen=settings"}}},
	}
	if titles.onlyA {
		list = list[:1]
	}
	for _, t := range list {
		toast, err := show(t.tag, t.title, t.line, t.actions...)
		if err != nil {
			return err
		}
		keep = append(keep, toast)
	}
	counted("after A and B")

	// The same tag and group replace a toast; removing a tag takes one away.
	again, err := show("spike-a", titles.label+" A: click this text", "Replaced: still one toast A")
	if err != nil {
		return err
	}
	keep = append(keep, again)
	counted("after showing A again")
	extra, err := show("spike-c", "Spike C", "Removed at once")
	if err != nil {
		return err
	}
	keep = append(keep, extra)
	counted("after C")
	if err := n.remove("spike-c"); err != nil {
		return fmt.Errorf("remove: %w", err)
	}
	counted("after removing C")

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	say(fmt.Sprintf("waiting up to %s for %d click(s)", wait, len(list)))
	clicked := map[string]bool{}
	timeout := time.After(wait)
	for {
		select {
		case e := <-events:
			say(e)
			if strings.HasPrefix(e, "ACTIVATED ") {
				_, argument, _ := strings.Cut(e, "argument=")
				clicked[argument] = true
				if len(clicked) == len(list) {
					say("every click received")
					runtime.KeepAlive(keep)
					return nil
				}
			}
		case <-timeout:
			say(fmt.Sprintf("time is up; %d of %d clicks received", len(clicked), len(list)))
			runtime.KeepAlive(keep)
			return nil
		case <-stop:
			say("interrupted")
			return nil
		}
	}
}

// register names the identity, per user: the same two things setup would write
// machine-wide for the product.
func register() error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, identityKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("create identity key: %w", err)
	}
	defer func() { _ = k.Close() }()
	if activatorCLSID != nil {
		if err := k.SetStringValue("CustomActivator", activatorCLSID.String()); err != nil {
			return err
		}
	}
	return k.SetStringValue("DisplayName", "SoiréeHost toast spike")
}

// cleanup removes our toasts, then the shortcut and the keys, and reports what
// is left.
func cleanup(n *notifications, shortcut, removeParent bool, say func(string)) error {
	if err := n.clear(); err != nil {
		say("clearing Notification Center: " + err.Error())
	}
	time.Sleep(2 * time.Second)
	if c, err := n.count(); err != nil {
		say("count after clearing: " + err.Error())
	} else {
		say(fmt.Sprintf("after clearing: Notification Center holds %d", c))
	}
	keys := []string{identityKey, settingsKey}
	if removeParent {
		keys = append(keys, parentKey) // only if it is empty: it has no subkeys then
	}
	var errs []error
	for _, key := range keys {
		err := registry.DeleteKey(registry.CURRENT_USER, key)
		switch {
		case err == nil:
			say(`removed HKCU\` + key)
		case errors.Is(err, registry.ErrNotExist):
			say(`not there: HKCU\` + key)
		case key != parentKey:
			errs = append(errs, fmt.Errorf(`delete HKCU\%s: %w`, key, err))
		}
	}
	if !shortcut {
		return errors.Join(errs...)
	}
	path, err := shortcutPath()
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	switch err := os.Remove(path); {
	case err == nil:
		say("removed " + path)
	case errors.Is(err, os.ErrNotExist):
		say("not there: " + path)
	default:
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func keyExists(path string) bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	_ = k.Close()
	return true
}
