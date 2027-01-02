// Command fakestdio is a fake stdio upstream for tests. It echoes every stdin line to stdout,
// except these commands:
//
//	env           print the environment as a JSON array
//	args          print os.Args[1:] as a JSON array
//	stderr N      write N lines "line i" to stderr, then print "ok"
//	stderrlong N  write one N-byte line to stderr, then print "ok"
//	closestdin    close stdin, print "closed", then hang: a write to the process then fails
//	child         start a grandchild in the same process group, print its PID
//	detach        start a grandchild in its own session (outside the group), print its PID
//	rawsyscall N [ARG...]  make system call N, print its errno. An ARG is an integer, or @W,W,... for
//	              a pointer to those words; an argument not given is invalid (all bits set)
//	detachtree    start a grandchild in its own session that starts a great-grandchild in another,
//	              print both PIDs
//	block         print "blocking", then never read stdin again
//	pause         print "paused", then read no stdin until SIGUSR1
//	crash         exit with status 3
//	open PATH     open PATH for reading, print "ok" or "error <reason>"
//	write PATH    create PATH and write to it, print "ok" or "error <reason>"
//	readlink PATH print "ok" when PATH is a symbolic link it may read, or "error <reason>"
//	chmod PATH    make PATH mode 0666, print "ok" or "error <reason>"
//	chtimes PATH  set PATH's access and modification times to the epoch, print "ok" or "error <reason>"
//	chown PATH    give PATH to the process's own uid and gid, print "ok" or "error <reason>"
//	relink PATH TARGET  remove PATH and make it a symbolic link to TARGET, print "ok" or "error <reason>"
//	script PATH   write a shell script to PATH that prints "rewritten", print "ok" or "error <reason>"
//	nonewprivs    print the NoNewPrivs line of /proc/self/status
//	tokenat PATH  ask the token socket at PATH, as "token" asks its own
//	kill PID      send signal 0 to PID, print "ok" or "error <reason>"
//	connect NAME  connect to the abstract Unix socket NAME (Linux), print "ok" or "error <reason>"
//
// A "large" request, in both modes, gets notifications and a result of the sizes it names (writeLarge).
//
// Flag -joingroup=PGID moves it from the process group it was started in to PGID.
//
// Flag -modern makes it a 2026-07-28 server (see serveModern), whose "progresshold" request sends one
// progress notification and is then held, like "hold", until a "release"; a subscriptions/listen with
// params.tag "holdack" is held the same way, unacknowledged, writing "holding listen" to stderr, and a
// tools/call to the tool "slow" is never answered. With
// -mcp, a tools/call is held, silently, until a "release", except a call to the tool "elicit",
// which asks the client. Flag -mcp makes it a 2025-11-25
// JSON-RPC server instead (see serveMCP), whose "progresshold" is the modern one's; with -stubborn as well, it then
// keeps running after stdin closes, ignoring SIGTERM. Flag -init=error, -init=exit or -init=hold
// makes initialize fail with a JSON-RPC error, exit the process, or be answered only on SIGUSR1 (writing
// "holding initialize" to stderr once it has read it); -init=block writes "blocking" to stderr and
// never reads stdin at all; a "hold" request writes "holding" to stderr once it is held;
// a -mcp server pings its client on each SIGUSR2, under the id "keepalive", and writes "ping answered: "
// and the answer to stderr;
// -init=largeerror fails it with an error of 600 KiB; -init=lognerror sends a notifications/message first, then an error
// of another code (-32022); -init=lognhold sends the notification and answers only on SIGUSR1. Flag -silentdiscover makes serveMCP never answer server/discover,
// and -invaliddiscover answer it with -32602; flag -refusediscover=<data>, before -modern too, makes either server
// answer it with -32022 and that data (refuseDiscover);
// flag -exitondiscover, given before -modern, makes serveModern exit with status 3 on reading it,
// -otherera=<text>, before -modern too, makes the processes of a principal whose "<subject> <principal type>" contains text claim
// the other era than the server's own, and serveMCP refuse everyone else's tools requests before
// initialize (otherEra);
// -modernif=<path>, before -mcp, makes a process that finds a file at path as it starts serve as -modern does,
// so a test changes the server's era between two processes;
// -initcode=<path>, before -mcp and -modernif, makes either server answer initialize with a JSON-RPC error of the code
// in the file at path, while there is one;
// and -holddiscover, also before -modern, answer it only on SIGUSR1 (writing "holding discover" to
// stderr once it has read it); with -mcp -invaliddiscover, -holddiscover holds its -32602 the same way.
//
// Flag -readn=N writes "waiting" to stderr once it listens for SIGUSR1, reads no stdin until it,
// then reads exactly N bytes, writes "read N" to stderr, and reads nothing more until a second
// SIGUSR1: a test fills the stdin pipe first, so the process frees exactly N bytes of it. On the
// second, it reads the rest of stdin to its end and writes "rest COUNT LAST" to stderr, the count
// of bytes and the last one quoted, so the test can see what was written after the N.
//
// Flag -actearly has serveMCP act on a message before its newline: with more than 4 KiB of one read, and
// no newline yet, it writes "acted" to stderr and exits with status 3.
//
// Flag -stubborn keeps running after stdin closes and after SIGTERM, printing "stdin closed" and
// "got SIGTERM" to stdout when they happen. Mode "sleep" (first
// argument) blocks forever, ignoring SIGTERM; it is the grandchild.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "sleep" {
		signal.Ignore(syscall.SIGTERM)
		hang()
	}
	if len(os.Args) > 1 && os.Args[1] == "detachsleep" { // detachtree's child
		signal.Ignore(syscall.SIGTERM)
		c := detachedCmd("sleep")
		c.Stderr = os.Stderr
		if err := c.Start(); err != nil {
			fmt.Println("error " + err.Error())
		} else {
			fmt.Println(c.Process.Pid)
		}
		hang()
	}
	if len(os.Args) > 1 && os.Args[1] == "token" { // a child asking the token socket
		fmt.Println(askToken())
		return
	}
	stubborn, mcp := false, false
	for _, a := range os.Args[1:] {
		if v, ok := strings.CutPrefix(a, "-readn="); ok {
			readN(v)
		}
		if v, ok := strings.CutPrefix(a, "-joingroup="); ok { // leaves the group byward started it in for v
			if stubborn { // -stubborn comes first: a SIGTERM sent on the move must not end it before its handler is set
				signal.Ignore(syscall.SIGTERM)
			}
			pgid, err := strconv.Atoi(v)
			if err == nil {
				err = syscall.Setpgid(0, pgid)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "joingroup: "+err.Error())
				os.Exit(1)
			}
			continue
		}
		if v, ok := strings.CutPrefix(a, "-version="); ok {
			version = v
			continue
		}
		if v, ok := strings.CutPrefix(a, "-otherera="); ok { // before -modern, as -exitondiscover
			otherEraSet, otherEra = true, strings.Contains(os.Getenv("BYWARD_SUBJECT")+" "+os.Getenv("BYWARD_PRINCIPAL_TYPE"), v)
			continue
		}
		if v, ok := strings.CutPrefix(a, "-initcode="); ok {
			initCodePath = v
			continue
		}
		if v, ok := strings.CutPrefix(a, "-modernif="); ok {
			if _, err := os.Stat(v); err == nil { //nolint:gosec // G703: the path is the test's own flag
				serveModern()
				return
			}
			continue
		}
		if v, ok := strings.CutPrefix(a, "-refusediscover="); ok { // before -modern, as -exitondiscover
			refuseDiscover = json.RawMessage(`{"code":-32022,"message":"Unsupported protocol version","data":` + v + `}`)
			continue
		}
		if v, ok := strings.CutPrefix(a, "-init="); ok {
			initMode = v
			continue
		}
		switch a {
		case "-stubborn":
			stubborn = true
		case "-mcp":
			mcp = true
		case "-modern":
			serveModern()
			return
		case "-silentdiscover":
			silentDiscover = true
		case "-exitondiscover": // before -modern, which starts serving at once
			exitOnDiscover = true
		case "-holddiscover": // before -modern, as -exitondiscover
			holdDiscover = make(chan os.Signal, 1)
			signal.Notify(holdDiscover, syscall.SIGUSR1)
		case "-invaliddiscover":
			invalidDiscover = true
		case "-actearly":
			actEarly = true
		case "-tools":
			probeTools = true
		}
	}
	if mcp {
		serveMCP()
		if stubborn {
			signal.Ignore(syscall.SIGTERM)
			if writeOn != nil {
				<-writeOn
				_, _ = os.Stdout.Write(make([]byte, 1<<20)) // more than a pipe holds
				fmt.Fprintln(os.Stderr, "wrote on")
			}
			hang()
		}
		return
	}
	out := bufio.NewWriter(os.Stdout)
	var mu sync.Mutex
	reply := func(v any) {
		mu.Lock()
		defer mu.Unlock()
		if s, ok := v.(string); ok {
			_, _ = fmt.Fprintln(out, s)
		} else {
			b, _ := json.Marshal(v)
			_, _ = fmt.Fprintln(out, string(b))
		}
		_ = out.Flush()
	}
	if stubborn {
		terms := make(chan os.Signal, 1)
		signal.Notify(terms, syscall.SIGTERM)
		go func() {
			for range terms {
				reply("got SIGTERM")
			}
		}()
	}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		cmd, arg, _ := strings.Cut(line, " ")
		switch cmd {
		case "env":
			reply(os.Environ())
		case "args":
			reply(os.Args[1:])
		case "stderr":
			n, _ := strconv.Atoi(arg)
			for i := range n {
				fmt.Fprintf(os.Stderr, "line %d\n", i)
			}
			reply("ok")
		case "stderrlong":
			n, _ := strconv.Atoi(arg)
			fmt.Fprintln(os.Stderr, strings.Repeat("x", n))
			reply("ok")
		case "closestdin":
			_ = os.Stdin.Close()
			reply("closed")
			hang()
		case "child":
			c := exec.Command(os.Args[0], "sleep")    //nolint:gosec // G204: re-runs this test binary
			c.Stdout, c.Stderr = os.Stdout, os.Stderr // holds the pipes open while it lives
			if err := c.Start(); err != nil {
				reply("error " + err.Error())
				continue
			}
			reply(strconv.Itoa(c.Process.Pid))
		case "detach":
			c := detachedCmd("sleep")
			c.Stdout, c.Stderr = os.Stdout, os.Stderr
			if err := c.Start(); err != nil {
				reply("error " + err.Error())
				continue
			}
			reply(strconv.Itoa(c.Process.Pid))
		case "detachtree":
			reply(detachTree())
		case "token":
			reply(askToken())
		case "tokenchild":
			reply(tokenFromChild())
		case "block":
			reply("blocking")
			hang()
		case "pause":
			pauseReading(func() { reply("paused") })
		case "crash":
			os.Exit(3)
		case "open":
			f, err := os.Open(arg) //nolint:gosec // G304: the test names the path it probes
			if err == nil {
				_ = f.Close()
			}
			reply(outcome(err))
		case "write":
			reply(outcome(os.WriteFile(arg, []byte("x"), 0o600)))
		case "relink":
			path, target, _ := strings.Cut(arg, " ")
			err := os.RemoveAll(path)
			if err == nil {
				err = os.Symlink(target, path)
			}
			reply(outcome(err))
		case "script":
			reply(outcome(os.WriteFile(arg, []byte("#!/bin/sh\necho rewritten\n"), 0o700))) //nolint:gosec // G306: a script the next process runs
		case "readlink":
			_, err := os.Readlink(arg)
			reply(outcome(err))
		case "chmod":
			reply(outcome(os.Chmod(arg, 0o666))) //nolint:gosec // G302: the mode a hostile process would set
		case "chtimes":
			reply(outcome(os.Chtimes(arg, time.Unix(0, 0), time.Unix(0, 0))))
		case "chown":
			reply(outcome(os.Chown(arg, os.Getuid(), os.Getgid())))
		case "tokenat":
			reply(askTokenAt(arg))
		case "nonewprivs":
			reply(noNewPrivs())
		case "rawsyscall":
			reply(rawSyscall(strings.Fields(arg)))
		case "kill":
			pid, err := strconv.Atoi(arg)
			if err == nil {
				err = syscall.Kill(pid, 0)
			}
			reply(outcome(err))
		case "connect":
			c, err := net.Dial("unix", "@"+arg)
			if err == nil {
				_ = c.Close()
			}
			reply(outcome(err))
		default:
			reply(line)
		}
	}
	if stubborn {
		reply("stdin closed")
		hang()
	}
}

// rawSyscall makes the system call the "rawsyscall" command describes and answers its errno.
func rawSyscall(fields []string) string {
	const bad = ^uintptr(0)
	a := [7]uintptr{bad, bad, bad, bad, bad, bad, bad} // the number, then the arguments
	if len(fields) == 0 || len(fields) > len(a) {
		return "error want a call number and up to six arguments"
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	for i, f := range fields {
		list, isPointer := strings.CutPrefix(f, "@")
		var words []uintptr
		for _, w := range strings.Split(list, ",") {
			v, err := strconv.ParseUint(w, 0, strconv.IntSize)
			if err != nil {
				return "error " + err.Error()
			}
			words = append(words, uintptr(v))
		}
		a[i] = words[0]
		if isPointer {
			pin.Pin(&words[0])
			a[i] = uintptr(unsafe.Pointer(&words[0])) //nolint:gosec // G103: the call reads the words, which stay pinned
		}
	}
	_, _, e := syscall.Syscall6(a[0], a[1], a[2], a[3], a[4], a[5], a[6])
	return strconv.Itoa(int(e))
}

// readN serves -readn: it waits for SIGUSR1, reads exactly n bytes of stdin, says so on stderr,
// and reads nothing more until a second SIGUSR1; then it reads stdin to its end and writes
// "rest COUNT LAST" to stderr. A SIGUSR2 in place of either SIGUSR1 closes stdin unread, writes
// "closed" to stderr and hangs: a process whose reader is gone while it keeps running.
func readN(n string) {
	size, err := strconv.Atoi(n)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bad -readn:", err)
		os.Exit(2)
	}
	usr1, usr2 := make(chan os.Signal, 1), make(chan os.Signal, 1)
	signal.Notify(usr1, syscall.SIGUSR1)
	signal.Notify(usr2, syscall.SIGUSR2)
	await := func() { // the next SIGUSR1; a SIGUSR2 closes stdin and hangs instead
		select {
		case <-usr1:
		case <-usr2:
			_ = os.Stdin.Close()
			fmt.Fprintln(os.Stderr, "closed")
			hang()
		}
	}
	fmt.Fprintln(os.Stderr, "waiting") // the signals' defaults would end the process before this
	await()
	if _, err := io.ReadFull(os.Stdin, make([]byte, size)); err != nil {
		fmt.Fprintln(os.Stderr, "read:", err)
		os.Exit(2)
	}
	fmt.Fprintln(os.Stderr, "read", size)
	await()
	rest, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "read:", err)
		os.Exit(2)
	}
	last := ""
	if len(rest) > 0 {
		last = string(rest[len(rest)-1:])
	}
	fmt.Fprintf(os.Stderr, "rest %d %q\n", len(rest), last)
	hang()
}

// detachedCmd is this binary run in mode, in a session of its own; the caller sets its pipes and
// starts it.
func detachedCmd(mode string) *exec.Cmd {
	c := exec.Command(os.Args[0], mode) //nolint:gosec // G204: re-runs this test binary
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return c
}

// detachTree starts a child in a session of its own that starts a grandchild in another, and
// answers "CHILD GRANDCHILD", their PIDs.
func detachTree() string {
	c := detachedCmd("detachsleep")
	c.Stderr = os.Stderr
	out, err := c.StdoutPipe()
	if err != nil {
		return "error " + err.Error()
	}
	if err := c.Start(); err != nil {
		return "error " + err.Error()
	}
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		return "error " + err.Error()
	}
	return strconv.Itoa(c.Process.Pid) + " " + strings.TrimSpace(line)
}

// hang blocks forever. A bare select{} would let the runtime's deadlock detector end the
// program once no other goroutine exists.
func hang() {
	for {
		time.Sleep(time.Hour)
	}
}

// methodNotFound is the JSON-RPC error for a method, or a modern tool, the fake does not serve.
var methodNotFound = json.RawMessage(`{"code":-32601,"message":"Method not found"}`)

type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

// probeTools (flag -tools, with -mcp) adds tools/list, listing the tools env, open and tokenat, and
// answers a tools/call of one of them with what the method of the same name returns, as its one
// text content (env's lines joined by newlines), so a gateway, which calls only tools, can probe.
// It lists elicit too, so a gateway, which calls only listed tools, can park on its question.
var probeTools bool

// serveMCP answers JSON-RPC requests on stdin by method:
//
//	initialize   a 2025-11-25 InitializeResult
//	echo         its params as the result
//	line         the request's stdin line, exactly as received, as a JSON string result
//	noresult     a response with neither result nor error
//	progress     two notifications/progress, then the result
//	progressfor  one notification (params.method, else notifications/progress) with params.token,
//	             written as given, as its progressToken (none when params.token is absent), then the
//	             result "ok"
//	ask          a sampling/createMessage request to the client; the result is the client's answer
//	asktwo       two of them at once; the result is the later answer
//	askagain     one, and another once it is answered; the result is the second answer
//	pingask      a ping to the client at once, whose answer it does not wait for, and an "ask" at the next "release"
//	tools/list   with -tools, the tools env, open, tokenat and elicit (probeTools); without, method not found
//	tools/call   of the tool "elicit": an elicitation/create request to the client with
//	             params.arguments as its params; the result is the client's answer. With -tools,
//	             of env, open or tokenat: what probeTools says. Any other tool is held like "hold",
//	             silently. With "crash": true among its arguments, any tool exits as "crash" does,
//	             and with "log": true "elicit" sends a notifications/message after its request
//	hold         no answer until a later "release" request
//	release      answers itself and every held request
//	announce     the result, then a notifications/message after 50 ms (outside any request)
//	raw          the result, written with a bare CR as whitespace
//	answeras     the result "answered", under params.id written exactly as given (a re-encoded or another id)
//	env          the environment as the result
//	asklater     the result, then a sampling/createMessage request after 50 ms (outside any request)
//	floodlater   the result, then params.n notifications/message with params.i = 0..n-1 (outside any request)
//	last         the last client response that matched no "ask", variant of it or "elicit" tools/call, or null
//	crash        exit with status 3
//	closestdout  close stdout and keep reading stdin
//	open         "ok" if params.path opens, else "error" and why
//	tokenat      the answer of the token socket at params.path, or "error" and why
//	relink       replace params.path with a symbolic link to params.target: "ok", or "error" and why
//
// A response from the client is matched to an "ask", its variants or an "elicit" tools/call by id; others are kept for "last".
// Notifications are ignored.
// silentDiscover (flag -silentdiscover) makes serveMCP never answer server/discover, like a legacy
// server that ignores unknown requests.
var silentDiscover bool

// invalidDiscover (flag -invaliddiscover) makes serveMCP answer server/discover with JSON-RPC
// -32602 "Invalid request parameters", as the Python SDK answers any request before initialize.
var invalidDiscover bool

// refuseDiscover (flag -refusediscover=<data>, given before -modern) is the JSON-RPC error serveMCP and
// serveModern answer server/discover with, as a server that does not speak the version asked for does; nil
// without the flag.
var refuseDiscover json.RawMessage

// otherEra (flag -otherera=<text>, given before -modern) is whether this process serves a principal whose
// "<subject> <principal type>" contains text: it then answers server/discover as the other era than its server's own,
// serveMCP with a DiscoverResult and serveModern with method not found, as a process its user has
// taken over could (#1323). With the flag (otherEraSet), serveMCP refuses every other user's tools
// requests before initialize, as the Python SDK does.
var otherEra, otherEraSet bool

// initCodePath (flag -initcode=<path>) is the file with the code initialize is refused with; "" for none.
var initCodePath string

// initRefusal is the error initialize is refused with now, or nil.
func initRefusal() json.RawMessage {
	code, err := os.ReadFile(initCodePath) //nolint:gosec // G304: the path is the test's own flag
	if err != nil {
		return nil
	}
	return json.RawMessage(`{"code":` + string(code) + `,"message":"initialize refused"}`)
}

// discoverResult is a 2026-07-28 server's answer to server/discover.
var discoverResult = map[string]any{"resultType": "complete", "supportedVersions": []string{"2026-07-28"},
	"capabilities": map[string]any{}, "ttlMs": 0, "cacheScope": "public"}

// holdDiscover (flag -holddiscover, given before -modern) makes serveModern write "holding
// discover" to stderr once it has read server/discover, then answer it only on SIGUSR1; with -mcp
// -invaliddiscover, serveMCP holds its -32602 the same way.
var holdDiscover chan os.Signal

// actEarly (flag -actearly) makes serveMCP act on the first part of a long message and exit.
var actEarly bool

// exitOnDiscover (flag -exitondiscover, given before -modern) makes serveModern exit with status 3
// when it reads server/discover, without answering it.
var exitOnDiscover bool

// writeOn, once serveMCP has had a "partial", has a -stubborn process whose stdin has closed write 1 MiB more on
// SIGUSR1, and then "wrote on" to stderr.
var writeOn chan os.Signal

// initMode is how serveMCP answers initialize: "" (normally), error, exit, hold, or block (it never
// reads stdin, so a write to it waits once the pipe is full). version is the
// protocol version its InitializeResult names (flag -version=; "none" leaves it out).
var initMode, version = "", "2025-11-25"

// pauseReading runs answer, then waits for SIGUSR1. Stdin's only reader calls it, so no read is under
// way meanwhile, as one can be in a process suspended by SIGSTOP.
func pauseReading(answer func()) {
	resume := make(chan os.Signal, 1)
	signal.Notify(resume, syscall.SIGUSR1) // before the answer, so a signal sent after it is caught
	answer()
	<-resume
	signal.Stop(resume)
}

func serveMCP() {
	if initMode == "block" {
		fmt.Fprintln(os.Stderr, "blocking") // the process has started; stdin is never read
		hang()
	}
	out := bufio.NewWriter(os.Stdout)
	var mu sync.Mutex
	write := func(m message) {
		m.JSONRPC = "2.0"
		b, _ := json.Marshal(m)
		mu.Lock()
		defer mu.Unlock()
		_, _ = out.Write(append(b, '\n'))
		_ = out.Flush()
	}
	result := func(id json.RawMessage, v any) {
		b, _ := json.Marshal(v)
		write(message{ID: id, Result: b})
	}
	initResult := func(id json.RawMessage) {
		res := map[string]any{"protocolVersion": version, "capabilities": map[string]any{},
			"serverInfo": map[string]any{"name": "fakestdio", "version": "0"}}
		if version == "none" {
			delete(res, "protocolVersion")
		}
		result(id, res)
	}
	var answerInit chan os.Signal // -init=hold and -init=lognhold answer the held initialize on SIGUSR1
	if initMode == "hold" || initMode == "lognhold" {
		answerInit = make(chan os.Signal, 1)
		signal.Notify(answerInit, syscall.SIGUSR1)
	}
	pings := make(chan os.Signal, 1)
	signal.Notify(pings, syscall.SIGUSR2)
	go func() {
		for range pings {
			write(message{ID: json.RawMessage(`"keepalive"`), Method: "ping"})
		}
	}()
	var held []json.RawMessage
	asks := map[string]json.RawMessage{} // our request id -> the client request waiting on it
	n := 0
	question := func(waiting json.RawMessage, method string, params json.RawMessage) { // the client request waiting gets its answer
		n++
		id := json.RawMessage(fmt.Sprintf(`"srv-%d"`, n))
		asks[string(id)] = waiting
		write(message{ID: id, Method: method, Params: params})
	}
	ask := func(waiting json.RawMessage) { question(waiting, "sampling/createMessage", json.RawMessage(`{}`)) }
	more := map[string]func(json.RawMessage){} // what the first answer to a client request leads to, instead of its result
	var onRelease []json.RawMessage            // pingask's, which ask at the next release
	last := json.RawMessage("null")
	initialized := false
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	if actEarly {
		sc.Split(func(data []byte, atEOF bool) (int, []byte, error) {
			if len(data) > 4<<10 && bytes.IndexByte(data, '\n') < 0 {
				fmt.Fprintln(os.Stderr, "acted")
				os.Exit(3)
			}
			return bufio.ScanLines(data, atEOF)
		})
	}
	for sc.Scan() {
		var m message
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		if m.Method == "" { // a response to one of our requests
			if waiting, ok := asks[string(m.ID)]; ok {
				delete(asks, string(m.ID))
				if next, ok := more[string(waiting)]; ok {
					delete(more, string(waiting))
					next(waiting)
					continue
				}
				answer := m.Result
				if answer == nil {
					answer = m.Error
				}
				write(message{ID: waiting, Result: answer})
			} else {
				if string(m.ID) == `"keepalive"` {
					fmt.Fprintln(os.Stderr, "ping answered: "+sc.Text())
				}
				last = append(json.RawMessage(nil), sc.Bytes()...)
			}
			continue
		}
		if m.ID == nil {
			continue
		}
		if m.Method == "server/discover" && silentDiscover {
			continue
		}
		if m.Method == "server/discover" && otherEra {
			result(m.ID, discoverResult)
			continue
		}
		if m.Method == "server/discover" && refuseDiscover != nil {
			write(message{ID: m.ID, Error: refuseDiscover})
			continue
		}
		initialized = initialized || m.Method == "initialize"
		if otherEraSet && !otherEra && !initialized && strings.HasPrefix(m.Method, "tools/") {
			write(message{ID: m.ID, Error: json.RawMessage(`{"code":-32602,"message":"Invalid request parameters"}`)})
			continue
		}
		if m.Method == "server/discover" && invalidDiscover { // as the Python SDK answers a request before initialize
			invalid := func(id json.RawMessage) {
				write(message{ID: id, Error: json.RawMessage(`{"code":-32602,"message":"Invalid request parameters"}`)})
			}
			if holdDiscover != nil {
				fmt.Fprintln(os.Stderr, "holding discover")
				go func(id json.RawMessage) { <-holdDiscover; invalid(id) }(m.ID)
				continue
			}
			invalid(m.ID)
			continue
		}
		if m.Method == "pauseread" {
			pauseReading(func() { result(m.ID, "paused") })
			continue
		}
		switch m.Method {
		case "initialize":
			if refusal := initRefusal(); refusal != nil {
				write(message{ID: m.ID, Error: refusal})
				continue
			}
			switch initMode {
			case "error":
				write(message{ID: m.ID, Error: json.RawMessage(`{"code":-32602,"message":"Unsupported protocol version"}`)})
				continue
			case "largeerror":
				write(message{ID: m.ID, Error: json.RawMessage(`{"code":-32602,"message":"` + strings.Repeat("e", 600<<10) + `"}`)})
				continue
			case "exit":
				os.Exit(4)
			case "hold":
				fmt.Fprintln(os.Stderr, "holding initialize")
				go func(id json.RawMessage) { <-answerInit; initResult(id) }(m.ID)
				continue
			case "lognhold":
				write(message{Method: "notifications/message", Params: json.RawMessage(`{"level":"info"}`)})
				go func(id json.RawMessage) { <-answerInit; initResult(id) }(m.ID)
				continue
			case "lognerror":
				write(message{Method: "notifications/message", Params: json.RawMessage(`{"level":"info"}`)})
				write(message{ID: m.ID, Error: json.RawMessage(`{"code":-32022,"message":"Unsupported protocol version"}`)})
				continue
			}
			initResult(m.ID)
		case "echo":
			write(message{ID: m.ID, Result: m.Params})
		case "token": // the token socket's answer, as the result
			result(m.ID, askToken())
		case "tokenchild":
			result(m.ID, tokenFromChild())
		case "line":
			result(m.ID, sc.Text())
		case "noresult":
			write(message{ID: m.ID})
		case "progress":
			for i := range 2 {
				write(message{Method: "notifications/progress", Params: json.RawMessage(fmt.Sprintf(`{"progress":%d}`, i))})
			}
			result(m.ID, "done")
		case "progresshold": // one progress notification, then held like "hold" until a "release"
			held = append(held, m.ID) // before the notification: a client releasing once it reads it finds it held (#1054)
			write(message{Method: "notifications/progress", Params: json.RawMessage(`{"progress":1}`)})
		case "progressfor":
			var p struct {
				Method string          `json:"method"`
				Token  json.RawMessage `json:"token"`
			}
			_ = json.Unmarshal(m.Params, &p)
			if p.Method == "" {
				p.Method = "notifications/progress"
			}
			params := `{"progress":1}`
			if p.Token != nil {
				params = `{"progressToken":` + string(p.Token) + `,"progress":1}`
			}
			write(message{Method: p.Method, Params: json.RawMessage(params)})
			result(m.ID, "ok")
		case "ask":
			ask(m.ID)
		case "asktwo":
			more[string(m.ID)] = func(json.RawMessage) {} // the other question's answer is the result
			ask(m.ID)
			ask(m.ID)
		case "askagain":
			more[string(m.ID)] = ask
			ask(m.ID)
		case "pingask":
			onRelease = append(onRelease, m.ID)
			write(message{ID: json.RawMessage(`"ping"`), Method: "ping"})
		case "hold":
			held = append(held, m.ID)
			fmt.Fprintln(os.Stderr, "holding")
		case "tools/list":
			if !probeTools {
				write(message{ID: m.ID, Error: methodNotFound})
				break
			}
			tool := func(name string) map[string]any {
				return map[string]any{"name": name, "inputSchema": map[string]any{"type": "object"}}
			}
			result(m.ID, map[string]any{"tools": []any{tool("env"), tool("open"), tool("tokenat"), tool("elicit")}})
		case "tools/call":
			var call struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			_ = json.Unmarshal(m.Params, &call)
			var args struct{ Crash, Log bool }
			if _ = json.Unmarshal(call.Arguments, &args); args.Crash {
				os.Exit(3)
			}
			if text, ok := probeTool(call.Name, call.Arguments); ok && probeTools {
				result(m.ID, map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}})
				break
			}
			if call.Name != "elicit" {
				held = append(held, m.ID)
				break
			}
			question(m.ID, "elicitation/create", call.Arguments)
			if args.Log {
				write(message{Method: "notifications/message", Params: json.RawMessage(`{"level":"info","data":"waiting"}`)})
			}
		case "release":
			for _, id := range onRelease { // before the held results: those requests are still in flight
				ask(id)
			}
			onRelease = nil
			for _, id := range held {
				result(id, "released")
			}
			held = nil
			result(m.ID, "ok")
		case "announce":
			result(m.ID, "ok")
			go func() {
				time.Sleep(50 * time.Millisecond)
				write(message{Method: "notifications/message", Params: json.RawMessage(`{"level":"info"}`)})
			}()
		case "answeras": // the result under params.id, written as given: a re-encoded id, or another one
			var p struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(m.Params, &p)
			mu.Lock()
			_, _ = fmt.Fprintf(out, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":\"answered\"}\n", p.ID)
			_ = out.Flush()
			mu.Unlock()
		case "raw":
			mu.Lock()
			_, _ = fmt.Fprintf(out, "{\"jsonrpc\":\"2.0\",\r\"id\":%s,\"result\":\"raw\"}\n", m.ID)
			_ = out.Flush()
			mu.Unlock()
		case "env":
			result(m.ID, os.Environ())
		case "asklater":
			result(m.ID, "ok")
			go func() {
				time.Sleep(50 * time.Millisecond)
				write(message{ID: json.RawMessage(`"srv-later"`), Method: "sampling/createMessage", Params: json.RawMessage(`{}`)})
			}()
		case "large":
			writeLarge(m, nil, write, &mu, out)
		case "partial": // params.n bytes of a line it does not finish; with -stubborn, see writeOn
			var p struct{ N int }
			_ = json.Unmarshal(m.Params, &p)
			writeOn = make(chan os.Signal, 1)
			signal.Notify(writeOn, syscall.SIGUSR1) // before the output that tells the test to go on
			mu.Lock()
			_, _ = fmt.Fprint(out, strings.Repeat("y", p.N))
			_ = out.Flush()
			mu.Unlock()
		case "badlines": // an empty line and lines that are no JSON-RPC messages, then the result
			var p struct{ N int }
			_ = json.Unmarshal(m.Params, &p)
			mu.Lock()
			_, _ = fmt.Fprintln(out)
			for range p.N {
				_, _ = fmt.Fprintln(out, "not JSON-RPC")
			}
			mu.Unlock()
			result(m.ID, "ok")
		case "floodlater":
			var p struct{ N int }
			_ = json.Unmarshal(m.Params, &p)
			result(m.ID, "ok")
			go func() {
				for i := range p.N {
					write(message{Method: "notifications/message", Params: json.RawMessage(fmt.Sprintf(`{"i":%d}`, i))})
				}
			}()
		case "last":
			write(message{ID: m.ID, Result: last})
		case "crash":
			os.Exit(3)
		case "closestdout":
			_ = os.Stdout.Close()
		case "open", "chmod", "tokenat":
			text, _ := probeTool(m.Method, m.Params)
			result(m.ID, text)
		case "relink":
			var p struct{ Path, Target string }
			_ = json.Unmarshal(m.Params, &p)
			err := os.RemoveAll(p.Path)
			if err == nil {
				err = os.Symlink(p.Target, p.Path)
			}
			result(m.ID, outcome(err))
		default:
			write(message{ID: m.ID, Error: methodNotFound})
		}
	}
}

// serveModern is a 2026-07-28 server: it answers server/discover and handles each request in its
// own goroutine, so answers and notifications for concurrent requests interleave. Methods:
//
//	echo        its params as the result
//	progress    three notifications/progress for params._meta.progressToken, each with
//	            message = params.tag, then the result {"tag": params.tag}
//	log         a notifications/message if params._meta carries io.modelcontextprotocol/logLevel,
//	            then the result {"tag": params.tag}
//	block       the result "blocking", then never read stdin again: a later write to it fills
//	            the pipe and blocks
//	hold        no answer until a later "release"; a notifications/cancelled for it is recorded
//	release     "released" to every held request, then the result "ok"
//	cancelled   the request ids notifications/cancelled has named so far
//	ask         writes a JSON-RPC request to stdout (which a modern server must not), then waits
//	            for the answer and returns it as the result
//	stray       writes a notification unrelated to any request, then the result
//	crash       exits with status 3
//	env         the environment as the result
//	holds       how many requests it holds
//	pauseread   "paused", then nothing is read from stdin until SIGUSR1 (serveMCP has it too)
//	pingflood   params.n pings, then it never reads stdin again, and gives no result
//	burst       params.n notifications/progress for the token, written with no gap, then the result
//	discovers   how many server/discover requests it has answered
//	strayresponse  a response with an id nobody sent, then the result
//	strayprogress  a progress notification for a token nobody sent, then the result
//	answerexit  the result, then exits at once
//	closestdin  closes stdin, then the result "closed"; it reads nothing more and keeps running
//	subscriptions/listen  notifications/subscriptions/acknowledged for it, then no answer
//	notify      a notifications/tools/list_changed on every open listen, then the result
//	endlistens  a completion result for every open listen, then its own result
//	teardown    10 list_changed and then a notifications/cancelled for every open listen, written
//	            together, then the result
//	endforeign  a completion result for every open listen whose _meta names another id
//	endrepeated a completion result for every open listen whose _meta repeats the subscription id
//	listens     the ids of the open listens, as the upstream received them
//	refuselisten  an error answer, with no result, for every open listen
//	strayscribe a notification for a subscription nobody opened, then the result
//	straycancel a notifications/cancelled for a request nobody sent, then the result
//	cancelself  a notifications/cancelled naming this request, then the result
//	scribeself  a notification whose subscription id is this request's, then the result
//	dupresult   a result object with a repeated key, under the request's id
//	dupid       a response with the id repeated
//	tools/call  of the tool "elicit": without params.requestState, an input_required result
//	            asking, as "who", for an elicitation/create with params.arguments as its params,
//	            with the requestState "step=1"; with it, a complete result whose structuredContent
//	            holds params.requestState and params.inputResponses as received
func serveModern() {
	out := bufio.NewWriter(os.Stdout)
	var mu sync.Mutex
	write := func(m message) {
		m.JSONRPC = "2.0"
		b, _ := json.Marshal(m)
		mu.Lock()
		defer mu.Unlock()
		_, _ = out.Write(append(b, '\n'))
		_ = out.Flush()
	}
	result := func(id json.RawMessage, v any) {
		b, _ := json.Marshal(v)
		write(message{ID: id, Result: b})
	}
	var cmu sync.Mutex
	cancelled := []json.RawMessage{}
	var listens []json.RawMessage
	var held []json.RawMessage
	takeListens := func() []json.RawMessage {
		cmu.Lock()
		defer cmu.Unlock()
		l := listens
		listens = nil
		return l
	}
	sub := func(id json.RawMessage) string {
		return `"_meta":{"io.modelcontextprotocol/subscriptionId":` + string(id) + `}`
	}
	answers := map[string]chan json.RawMessage{}
	type params struct {
		Tag  string `json:"tag"`
		Meta struct {
			ProgressToken json.RawMessage `json:"progressToken"`
			LogLevel      string          `json:"io.modelcontextprotocol/logLevel"`
		} `json:"_meta"`
		RequestID json.RawMessage `json:"requestId"`
	}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	n := 0
	var discovers atomic.Int64
	for sc.Scan() {
		var m message
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		var p params
		_ = json.Unmarshal(m.Params, &p)
		if m.Method == "" { // an answer to "ask"
			cmu.Lock()
			if ch, ok := answers[string(m.ID)]; ok {
				ch <- append(json.RawMessage(nil), sc.Bytes()...)
			}
			cmu.Unlock()
			continue
		}
		if m.ID == nil {
			if m.Method == "notifications/cancelled" {
				cmu.Lock()
				cancelled = append(cancelled, p.RequestID)
				cmu.Unlock()
			}
			continue
		}
		if m.Method == "block" { // here, by stdin's only reader, so nothing reads it after the answer
			result(m.ID, "blocking")
			hang()
		}
		if m.Method == "pauseread" {
			pauseReading(func() { result(m.ID, "paused") })
			continue
		}
		if m.Method == "pingflood" { // here, by stdin's only reader, so it reads nothing more
			var f struct{ N int }
			_ = json.Unmarshal(m.Params, &f)
			for i := range f.N {
				write(message{ID: json.RawMessage(strconv.Itoa(i)), Method: "ping"})
			}
			hang()
		}
		if m.Method == "hold" { // registered in stdin order, before any later "release" is read
			cmu.Lock()
			held = append(held, m.ID)
			cmu.Unlock()
			fmt.Fprintln(os.Stderr, "holding")
			continue
		}
		// Closed here, by stdin's only reader, and before the answer: once it is answered, every write
		// to stdin fails.
		if m.Method == "closestdin" {
			_ = os.Stdin.Close()
			result(m.ID, "closed")
			hang()
		}
		n++
		id, k := m.ID, n
		go func() {
			switch m.Method {
			case "initialize":
				refusal := initRefusal()
				if refusal == nil {
					refusal = methodNotFound
				}
				write(message{ID: id, Error: refusal})
			case "server/discover":
				if exitOnDiscover {
					os.Exit(3)
				}
				if holdDiscover != nil {
					fmt.Fprintln(os.Stderr, "holding discover")
					<-holdDiscover
				}
				if otherEra {
					write(message{ID: id, Error: methodNotFound})
					return
				}
				discovers.Add(1)
				if refuseDiscover != nil {
					write(message{ID: id, Error: refuseDiscover})
					return
				}
				result(id, discoverResult)
			case "echo":
				write(message{ID: id, Result: m.Params})
			case "tools/call":
				var call struct {
					Name           string          `json:"name"`
					Arguments      json.RawMessage `json:"arguments"`
					RequestState   json.RawMessage `json:"requestState"`
					InputResponses json.RawMessage `json:"inputResponses"`
				}
				_ = json.Unmarshal(m.Params, &call)
				for _, v := range []*json.RawMessage{&call.Arguments, &call.InputResponses} {
					if *v == nil { // absent: null, so the result built around it is still JSON and is written
						*v = json.RawMessage("null")
					}
				}
				if call.Name == "slow" { // never answered
					return
				}
				if call.Name != "elicit" { // any other tool is not found, as the default case answers
					write(message{ID: id, Error: methodNotFound})
					return
				}
				if call.RequestState == nil {
					write(message{ID: id, Result: json.RawMessage(`{"resultType":"input_required","inputRequests":{"who":{"method":"elicitation/create","params":` +
						string(call.Arguments) + `}},"requestState":"step=1"}`)})
					return
				}
				write(message{ID: id, Result: json.RawMessage(`{"resultType":"complete","content":[],"structuredContent":{"requestState":` +
					string(call.RequestState) + `,"inputResponses":` + string(call.InputResponses) + `}}`)})
			case "progress":
				for i := range 3 {
					time.Sleep(time.Duration(1+k%3) * time.Millisecond)
					write(message{Method: "notifications/progress", Params: json.RawMessage(fmt.Sprintf(
						`{"progressToken":%s,"progress":%d,"message":%q}`, p.Meta.ProgressToken, i+1, p.Tag))})
				}
				result(id, map[string]string{"tag": p.Tag})
			case "progresshold": // one progress notification, then held until a "release": a first answer in time, the last one late
				// Held before the notification is written: a client that sends "release" once it has
				// read the notification always finds it held (#1054).
				cmu.Lock()
				held = append(held, id)
				cmu.Unlock()
				write(message{Method: "notifications/progress", Params: json.RawMessage(fmt.Sprintf(`{"progressToken":%s,"progress":1}`, p.Meta.ProgressToken))})
			case "log":
				if p.Meta.LogLevel != "" {
					write(message{Method: "notifications/message", Params: json.RawMessage(fmt.Sprintf(`{"level":"info","data":%q}`, p.Tag))})
				}
				result(id, map[string]string{"tag": p.Tag})
			case "release":
				cmu.Lock()
				h := held
				held = nil
				cmu.Unlock()
				for _, hid := range h {
					result(hid, "released")
				}
				result(id, "ok")
			case "holds":
				cmu.Lock()
				n := len(held)
				cmu.Unlock()
				result(id, n)
			case "cancelled":
				cmu.Lock()
				ids := append([]json.RawMessage(nil), cancelled...)
				cmu.Unlock()
				result(id, ids)
			case "ask":
				ask := json.RawMessage(fmt.Sprintf(`"ask-%d"`, k))
				ch := make(chan json.RawMessage, 1)
				cmu.Lock()
				answers[string(ask)] = ch
				cmu.Unlock()
				write(message{ID: ask, Method: "roots/list", Params: json.RawMessage(`{}`)})
				write(message{ID: id, Result: <-ch})
			case "crash":
				os.Exit(3)
			case "env":
				result(id, os.Environ())
			case "large":
				writeLarge(m, p.Meta.ProgressToken, write, &mu, out)
			case "burst":
				var b struct{ N int }
				_ = json.Unmarshal(m.Params, &b)
				mu.Lock()
				for i := range b.N {
					_, _ = fmt.Fprintf(out, `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":%s,"progress":%d}}`+"\n", p.Meta.ProgressToken, i+1)
				}
				_, _ = fmt.Fprintf(out, `{"jsonrpc":"2.0","id":%s,"result":"done"}`+"\n", id)
				_ = out.Flush()
				mu.Unlock()
			case "discovers":
				result(id, discovers.Load())
			case "strayresponse":
				write(message{ID: json.RawMessage(`"nobody"`), Result: json.RawMessage(`{}`)})
				result(id, "ok")
			case "strayprogress":
				write(message{Method: "notifications/progress", Params: json.RawMessage(`{"progressToken":"nobody","progress":1}`)})
				result(id, "ok")
			case "subscriptions/listen":
				if p.Tag == "holdack" { // held, unacknowledged, until a "release": a subscription that says nothing yet
					cmu.Lock()
					held = append(held, id)
					cmu.Unlock()
					fmt.Fprintln(os.Stderr, "holding listen")
					break
				}
				cmu.Lock()
				listens = append(listens, id)
				cmu.Unlock()
				write(message{Method: "notifications/subscriptions/acknowledged", Params: json.RawMessage(`{` + sub(id) + `,"notifications":{"toolsListChanged":true}}`)})
			case "notify":
				cmu.Lock()
				l := append([]json.RawMessage(nil), listens...)
				cmu.Unlock()
				for _, lid := range l {
					write(message{Method: "notifications/tools/list_changed", Params: json.RawMessage(`{` + sub(lid) + `}`)})
				}
				result(id, len(l))
			case "endlistens":
				for _, lid := range takeListens() {
					write(message{ID: lid, Result: json.RawMessage(`{"resultType":"complete",` + sub(lid) + `}`)})
				}
				result(id, "ok")
			case "teardown":
				for _, lid := range takeListens() {
					mu.Lock()
					for i := range 10 {
						_, _ = fmt.Fprintf(out, `{"jsonrpc":"2.0","method":"notifications/tools/list_changed","params":{"n":%d,%s}}`+"\n", i, sub(lid))
					}
					_, _ = fmt.Fprintf(out, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":%s}}`+"\n", lid)
					_ = out.Flush()
					mu.Unlock()
				}
				result(id, "ok")
			case "endforeign":
				for _, lid := range takeListens() {
					write(message{ID: lid, Result: json.RawMessage(`{"resultType":"complete","_meta":{"io.modelcontextprotocol/subscriptionId":"byw-999999"}}`)})
				}
				result(id, "ok")
			case "endrepeated":
				for _, lid := range takeListens() {
					write(message{ID: lid, Result: json.RawMessage(`{"resultType":"complete","_meta":{"io.modelcontextprotocol/subscriptionId":` +
						string(lid) + `,"io.modelcontextprotocol/subscriptionId":"byw-999999"}}`)})
				}
				result(id, "ok")
			case "refuselisten":
				for _, lid := range takeListens() {
					write(message{ID: lid, Error: json.RawMessage(`{"code":-32602,"message":"no such subscription"}`)})
				}
				result(id, "ok")
			case "listens":
				cmu.Lock()
				l := append([]json.RawMessage{}, listens...)
				cmu.Unlock()
				result(id, l)
			case "strayscribe":
				write(message{Method: "notifications/tools/list_changed", Params: json.RawMessage(`{` + sub(json.RawMessage(`"byw-999999"`)) + `}`)})
				result(id, "ok")
			case "straycancel":
				write(message{Method: "notifications/cancelled", Params: json.RawMessage(`{"requestId":"byw-999999"}`)})
				result(id, "ok")
			case "cancelself":
				write(message{Method: "notifications/cancelled", Params: json.RawMessage(`{"requestId":` + string(id) + `}`)})
				result(id, "ok")
			case "scribeself":
				write(message{Method: "notifications/tools/list_changed", Params: json.RawMessage(`{` + sub(id) + `}`)})
				result(id, "ok")
			case "dupresult":
				mu.Lock()
				_, _ = fmt.Fprintf(out, `{"jsonrpc":"2.0","id":%s,"result":{"a":1,"a":2}}`+"\n", id)
				_ = out.Flush()
				mu.Unlock()
			case "dupid":
				mu.Lock()
				_, _ = fmt.Fprintf(out, `{"jsonrpc":"2.0","id":%s,"id":%s,"result":1}`+"\n", id, id)
				_ = out.Flush()
				mu.Unlock()
			case "answerexit":
				mu.Lock()
				_, _ = fmt.Fprintf(out, `{"jsonrpc":"2.0","id":%s,"result":"answered"}`+"\n", id)
				_ = out.Flush()
				os.Exit(0)
			case "strayas": // a notification for no request, under the method params.tag, params.n times or once
				var c struct{ N int }
				_ = json.Unmarshal(m.Params, &c)
				for range max(1, c.N) {
					write(message{Method: p.Tag, Params: json.RawMessage(`{}`)})
				}
				result(id, "ok")
			case "stray":
				write(message{Method: "notifications/tools/list_changed"})
				result(id, "ok")
			default:
				write(message{ID: id, Error: methodNotFound})
			}
		}()
	}
}

// writeLarge serves "large": params.n notifications of about params.size bytes each, for the progress token
// if there is one, then a result of about params.answer bytes, which it never holds whole: a test may
// limit the memory it shares with byward.
func writeLarge(m message, token json.RawMessage, write func(message), mu *sync.Mutex, out *bufio.Writer) {
	var p struct {
		N, Size, Answer int
		CR              bool // one in the answer, as white space
	}
	_ = json.Unmarshal(m.Params, &p)
	cr := ""
	if p.CR {
		cr = "\r"
	}
	if token == nil {
		token = json.RawMessage(`null`)
	}
	for i := range p.N {
		write(message{Method: "notifications/progress", Params: json.RawMessage(fmt.Sprintf(`{"progressToken":%s,"progress":%d,"message":%q}`, token, i+1, strings.Repeat("x", p.Size)))})
	}
	mu.Lock()
	defer mu.Unlock()
	_, _ = fmt.Fprintf(out, `{"jsonrpc":"2.0","id":%s,"result":%s"`, m.ID, cr)
	part := strings.Repeat("y", 64<<10)
	for left := p.Answer; left > 0; left -= len(part) {
		_, _ = out.WriteString(part[:min(left, len(part))])
	}
	_, _ = out.WriteString("\"}\n")
	_ = out.Flush()
}

// askToken asks the token socket (BYWARD_DOWNSTREAM_TOKEN_SOCKET) as an upstream server would and
// returns its answer line, or "error ..." when there is none.
func askToken() string {
	path := os.Getenv("BYWARD_DOWNSTREAM_TOKEN_SOCKET")
	if path == "" {
		return "error no BYWARD_DOWNSTREAM_TOKEN_SOCKET"
	}
	return askTokenAt(path)
}

// askTokenAt asks the token socket at path for a token.
func askTokenAt(path string) string {
	c, err := net.Dial("unix", path) //nolint:gosec // G704: dials the socket the proxy named for this test process
	if err != nil {
		return "error " + err.Error()
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte("{}\n")); err != nil {
		return "error " + err.Error()
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "error " + err.Error()
	}
	return strings.TrimSuffix(line, "\n")
}

// tokenFromChild asks the token socket from a child process, as a server started by a launcher
// (npx, uvx) would.
func tokenFromChild() string {
	out, err := exec.Command(os.Args[0], "token").Output() //nolint:gosec // G204: re-runs this test binary
	if err != nil {
		return "error " + err.Error()
	}
	return strings.TrimSuffix(string(out), "\n")
}

// probeTool is what the probe tool name (-tools) answers with args: env, open, chmod or tokenat, as the
// methods of the same names; ok is false for any other tool.
func probeTool(name string, args json.RawMessage) (text string, ok bool) {
	var p struct{ Path string }
	_ = json.Unmarshal(args, &p)
	switch name {
	case "env":
		return strings.Join(os.Environ(), "\n"), true
	case "open":
		f, err := os.Open(p.Path) //nolint:gosec // G304: the test names the path it probes; as the open method
		if err == nil {
			_ = f.Close()
		}
		return outcome(err), true
	case "chmod":
		return outcome(os.Chmod(p.Path, 0o666)), true //nolint:gosec // G302: as the chmod command
	case "tokenat":
		return askTokenAt(p.Path), true
	}
	return "", false
}

// outcome is "ok", or "error" and why.
func outcome(err error) string {
	if err != nil {
		return "error " + err.Error()
	}
	return "ok"
}

// noNewPrivs is the NoNewPrivs line of /proc/self/status, or "error" and why.
func noNewPrivs() string {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return "error " + err.Error()
	}
	for line := range strings.SplitSeq(string(b), "\n") {
		if strings.HasPrefix(line, "NoNewPrivs:") {
			return strings.Join(strings.Fields(line), " ")
		}
	}
	return "error no NoNewPrivs line"
}
