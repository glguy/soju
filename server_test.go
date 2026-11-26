package soju

import (
	"context"
	"fmt"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/irc.v4"

	"codeberg.org/emersion/soju/config"
	"codeberg.org/emersion/soju/database"
	"codeberg.org/emersion/soju/msgstore"
	"codeberg.org/emersion/soju/xirc"
)

var testServerPrefix = &irc.Prefix{Name: "soju-test-server"}

const (
	testUsername = "soju-test-user"
	testPassword = testUsername
)

type testingLogger struct {
	t *testing.T
}

func (tl testingLogger) Printf(format string, v ...interface{}) {
	tl.t.Logf(format, v...)
}

func createTempSqliteDB(t *testing.T) database.Database {
	if !database.SqliteEnabled {
		t.Skip("SQLite support is disabled")
	}

	db, err := database.OpenTempSqliteDB()
	if err != nil {
		t.Fatalf("failed to create temporary SQLite database: %v", err)
	}
	return db
}

func createTempPostgresDB(t *testing.T) database.Database {
	source, ok := os.LookupEnv("SOJU_TEST_POSTGRES")
	if !ok {
		t.Skip("set SOJU_TEST_POSTGRES to a connection string to execute PostgreSQL tests")
	}

	db, err := database.OpenTempPostgresDB(source)
	if err != nil {
		t.Fatalf("failed to create temporary PostgreSQL database: %v", err)
	}

	return db
}

func createTestUser(t *testing.T, db database.Database) *database.User {
	record := database.NewUser(testUsername)
	if err := record.SetPassword(testPassword); err != nil {
		t.Fatalf("failed to generate bcrypt hash: %v", err)
	}
	if err := db.StoreUser(context.Background(), record); err != nil {
		t.Fatalf("failed to store test user: %v", err)
	}

	return record
}

func createTestDownstream(t *testing.T, srv *Server) ircConn {
	c1, c2 := net.Pipe()
	go srv.serveConn(newNetIRCConn(c1))
	return newNetIRCConn(c2)
}

func createTestUpstream(t *testing.T, db database.Database, user *database.User) (*database.Network, net.Listener) {
	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("failed to create TCP listener: %v", err)
	}

	network := database.NewNetwork("irc+insecure://" + ln.Addr().String())
	network.Name = "testnet"
	if err := db.StoreNetwork(context.Background(), user.ID, network); err != nil {
		t.Fatalf("failed to store test network: %v", err)
	}

	return network, ln
}

func mustAccept(t *testing.T, ln net.Listener) ircConn {
	c, err := ln.Accept()
	if err != nil {
		t.Fatalf("failed accepting connection: %v", err)
	}
	return newNetIRCConn(c)
}

func expectMessage(t *testing.T, c ircConn, cmd string) *irc.Message {
	msg, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("failed to read IRC message (want %q): %v", cmd, err)
	}
	if msg.Command != cmd {
		t.Fatalf("invalid message received: want %q, got: %v", cmd, msg)
	}
	return msg
}

func roundtrip(t *testing.T, c ircConn) []*irc.Message {
	c.WriteMessage(&irc.Message{Command: "PING", Params: []string{"roundtrip"}})

	var msgs []*irc.Message
	for {
		msg, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("failed to read IRC message: %v", err)
		}

		if msg.Command == "PONG" {
			break
		}

		msgs = append(msgs, msg)
	}

	return msgs
}

func registerDownstreamConn(t *testing.T, c ircConn, network *database.Network) {
	c.WriteMessage(&irc.Message{
		Command: "PASS",
		Params:  []string{testPassword},
	})
	c.WriteMessage(&irc.Message{
		Command: "NICK",
		Params:  []string{testUsername},
	})
	c.WriteMessage(&irc.Message{
		Command: "USER",
		Params:  []string{testUsername + "/" + network.Name, "0", "*", testUsername},
	})

	expectMessage(t, c, irc.RPL_WELCOME)
}

func registerUpstreamConn(t *testing.T, c ircConn) {
	msg := expectMessage(t, c, "CAP")
	if msg.Params[0] != "LS" {
		t.Fatalf("invalid CAP LS: got: %v", msg)
	}
	msg = expectMessage(t, c, "NICK")
	nick := msg.Params[0]
	if nick != testUsername {
		t.Fatalf("invalid NICK: want %q, got: %v", testUsername, msg)
	}
	expectMessage(t, c, "USER")

	c.WriteMessage(&irc.Message{
		Prefix:  testServerPrefix,
		Command: irc.RPL_WELCOME,
		Params:  []string{nick, "Welcome!"},
	})
	c.WriteMessage(&irc.Message{
		Prefix:  testServerPrefix,
		Command: irc.RPL_YOURHOST,
		Params:  []string{nick, "Your host is soju-test-server"},
	})
	c.WriteMessage(&irc.Message{
		Prefix:  testServerPrefix,
		Command: irc.RPL_CREATED,
		Params:  []string{nick, "Who cares when the server was created?"},
	})
	c.WriteMessage(&irc.Message{
		Prefix:  testServerPrefix,
		Command: irc.RPL_MYINFO,
		Params:  []string{nick, testServerPrefix.Name, "soju", "aiwroO", "OovaimnqpsrtklbeI"},
	})
	c.WriteMessage(&irc.Message{
		Prefix:  testServerPrefix,
		Command: irc.ERR_NOMOTD,
		Params:  []string{nick, "No MOTD"},
	})
}

func newDebugLogger(t *testing.T) *DebugLogger {
	l := &DebugLogger{
		logger: &testingLogger{t},
	}
	l.debug.Store(true)
	return l
}

func testBroadcast(t *testing.T, db database.Database) {
	user := createTestUser(t, db)
	network, upstream := createTestUpstream(t, db, user)
	defer upstream.Close()

	srv := NewServer(db)
	srv.Logger = newDebugLogger(t)
	if err := srv.Start(); err != nil {
		t.Fatalf("failed to start server: %v", err)
	}
	defer srv.Shutdown()

	uc := mustAccept(t, upstream)
	defer uc.Close()
	registerUpstreamConn(t, uc)

	dc := createTestDownstream(t, srv)
	defer dc.Close()
	registerDownstreamConn(t, dc, network)

	noticeText := "This is a very important server notice."
	uc.WriteMessage(&irc.Message{
		Prefix:  testServerPrefix,
		Command: "NOTICE",
		Params:  []string{testUsername, noticeText},
	})

	var msg *irc.Message
	for {
		var err error
		msg, err = dc.ReadMessage()
		if err != nil {
			t.Fatalf("failed to read IRC message: %v", err)
		}
		if msg.Command == "NOTICE" {
			break
		}
	}

	if msg.Params[1] != noticeText {
		t.Fatalf("invalid NOTICE text: want %q, got: %v", noticeText, msg)
	}
}

func TestServer_broadcast(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		db := createTempSqliteDB(t)
		testBroadcast(t, db)
	})

	t.Run("postgres", func(t *testing.T) {
		db := createTempPostgresDB(t)
		testBroadcast(t, db)
	})
}

func testChatHistory(t *testing.T, msgStoreDriver msgstore.Driver, msgStorePath string) {
	db := createTempSqliteDB(t)

	user := createTestUser(t, db)
	network, upstream := createTestUpstream(t, db, user)
	defer upstream.Close()

	srv := NewServer(db)
	srv.Logger = newDebugLogger(t)

	cfg := *srv.Config()
	cfg.MsgStore = config.MsgStore{Driver: msgStoreDriver, Source: msgStorePath}
	srv.SetConfig(&cfg)

	if err := srv.Start(); err != nil {
		t.Fatalf("failed to start server: %v", err)
	}
	defer srv.Shutdown()

	uc := mustAccept(t, upstream)
	defer uc.Close()
	registerUpstreamConn(t, uc)

	texts := []string{
		"Hiya!",
		"How are you doing?",
		"Can I take a sip from your glass of soju?",
	}

	baseTime := time.Date(2023, 05, 23, 6, 0, 0, 0, time.UTC)
	for i, text := range texts {
		msgTime := baseTime.Add(time.Duration(i) * time.Second)
		uc.WriteMessage(&irc.Message{
			Tags:    irc.Tags{"time": xirc.FormatServerTime(msgTime)},
			Prefix:  &irc.Prefix{Name: "foo"},
			Command: "PRIVMSG",
			Params:  []string{testUsername, text},
		})
	}
	roundtrip(t, uc)

	dc := createTestDownstream(t, srv)
	defer dc.Close()
	registerDownstreamConn(t, dc, network)
	roundtrip(t, dc) // drain post-connection-registration messages

	testCases := []struct {
		Name    string
		Before  time.Time
		After   time.Time
		Between [2]time.Time
		Around  time.Time
		Limit   int
		Texts   []string
	}{
		{
			Name:   "before_all",
			Before: baseTime.Add(time.Duration(len(texts)) * time.Second),
			Texts:  texts,
		},
		{
			Name:   "before_none",
			Before: baseTime,
			Texts:  nil,
		},
		{
			Name:   "before_first",
			Before: baseTime.Add(time.Second),
			Texts:  texts[0:1],
		},
		{
			Name:   "before_with_limit",
			Before: baseTime.Add(time.Duration(len(texts)-1) * time.Second),
			Limit:  1,
			Texts:  texts[1:2],
		},
		{
			Name:  "after_all",
			After: baseTime.Add(-time.Second),
			Texts: texts,
		},
		{
			Name:  "after_none",
			After: baseTime.Add(time.Duration(len(texts)-1) * time.Second),
			Texts: nil,
		},
		{
			Name:  "after_all_but_first",
			After: baseTime,
			Texts: texts[1:],
		},
		{
			Name:  "after_with_limit",
			After: baseTime,
			Limit: 1,
			Texts: texts[1:2],
		},
		{
			Name: "between_all",
			Between: [2]time.Time{
				baseTime.Add(-time.Second),
				baseTime.Add(time.Duration(len(texts)) * time.Second),
			},
			Texts: texts,
		},
		{
			Name: "between_all_reverse",
			Between: [2]time.Time{
				baseTime.Add(time.Duration(len(texts)) * time.Second),
				baseTime.Add(-time.Second),
			},
			Texts: texts,
		},
		{
			Name: "between_middle",
			Between: [2]time.Time{
				baseTime,
				baseTime.Add(time.Duration(len(texts)-1) * time.Second),
			},
			Texts: texts[1:2],
		},
		{
			Name: "between_middle_reverse",
			Between: [2]time.Time{
				baseTime.Add(time.Duration(len(texts)-1) * time.Second),
				baseTime,
			},
			Texts: texts[1:2],
		},
		{
			Name: "between_last_two",
			Between: [2]time.Time{
				baseTime,
				baseTime.Add(time.Duration(len(texts)) * time.Second),
			},
			Texts: texts[1:],
		},
		{
			Name: "between_last_two_reverse",
			Between: [2]time.Time{
				baseTime.Add(time.Duration(len(texts)) * time.Second),
				baseTime,
			},
			Texts: texts[1:],
		},
		{
			Name: "between_first_two",
			Between: [2]time.Time{
				baseTime.Add(-time.Second),
				baseTime.Add(time.Duration(len(texts)-1) * time.Second),
			},
			Texts: texts[:2],
		},
		{
			Name: "between_first_two_reverse",
			Between: [2]time.Time{
				baseTime.Add(time.Duration(len(texts)-1) * time.Second),
				baseTime.Add(-time.Second),
			},
			Texts: texts[:2],
		},
		{
			Name: "between_with_limit",
			Between: [2]time.Time{
				baseTime,
				baseTime.Add(time.Duration(len(texts)) * time.Second),
			},
			Limit: 1,
			Texts: texts[1:2],
		},
		{
			Name:   "around_all",
			Around: baseTime.Add(time.Second),
			Texts:  texts,
		},
		{
			Name:   "around_with_limit",
			Around: baseTime.Add(time.Second + 500*time.Millisecond),
			Limit:  2,
			Texts:  texts[1:3],
		},
	}

	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			limit := "100"
			if tc.Limit != 0 {
				limit = fmt.Sprintf("%v", tc.Limit)
			}

			if !tc.Before.IsZero() {
				dc.WriteMessage(&irc.Message{
					Command: "CHATHISTORY",
					Params:  []string{"BEFORE", "foo", "timestamp=" + xirc.FormatServerTime(tc.Before), limit},
				})
			} else if !tc.After.IsZero() {
				dc.WriteMessage(&irc.Message{
					Command: "CHATHISTORY",
					Params:  []string{"AFTER", "foo", "timestamp=" + xirc.FormatServerTime(tc.After), limit},
				})
			} else if !tc.Between[0].IsZero() {
				dc.WriteMessage(&irc.Message{
					Command: "CHATHISTORY",
					Params: []string{
						"BETWEEN",
						"foo",
						"timestamp=" + xirc.FormatServerTime(tc.Between[0]),
						"timestamp=" + xirc.FormatServerTime(tc.Between[1]),
						limit,
					},
				})
			} else if !tc.Around.IsZero() {
				dc.WriteMessage(&irc.Message{
					Command: "CHATHISTORY",
					Params:  []string{"AROUND", "foo", "timestamp=" + xirc.FormatServerTime(tc.Around), limit},
				})
			} else {
				panic("no timestamp specified in test case")
			}

			var got []string
			for _, msg := range roundtrip(t, dc) {
				if msg.Command != "PRIVMSG" {
					t.Fatalf("unexpected reply: %v", msg)
				}
				got = append(got, msg.Params[1])
			}

			if !reflect.DeepEqual(got, tc.Texts) {
				t.Errorf("got %v, want %v", got, tc.Texts)
			}
		})
	}
}

func TestServer_chatHistory(t *testing.T) {
	t.Run("fs", func(t *testing.T) {
		testChatHistory(t, msgstore.DriverFS, t.TempDir())
	})

	t.Run("db", func(t *testing.T) {
		testChatHistory(t, msgstore.DriverDB, "")
	})
}

func expectMessageSkipping(t *testing.T, c ircConn, cmd string) *irc.Message {
	for {
		msg, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("failed to read IRC message (want %q): %v", cmd, err)
		}
		if msg.Command == cmd {
			return msg
		}
	}
}

// labeledResponseTest is a soju server connected to a fake upstream which
// supports labeled-response.
type labeledResponseTest struct {
	t       *testing.T
	srv     *Server
	network *database.Network
	uc      ircConn
}

func newLabeledResponseTest(t *testing.T) *labeledResponseTest {
	db := createTempSqliteDB(t)
	user := createTestUser(t, db)
	network, upstream := createTestUpstream(t, db, user)
	t.Cleanup(func() { upstream.Close() })

	srv := NewServer(db)
	srv.Logger = newDebugLogger(t)
	if err := srv.Start(); err != nil {
		t.Fatalf("failed to start server: %v", err)
	}
	t.Cleanup(srv.Shutdown)

	uc := mustAccept(t, upstream)
	t.Cleanup(func() { uc.Close() })

	// Register upstream, negotiating labeled-response
	expectMessage(t, uc, "CAP")
	expectMessage(t, uc, "NICK")
	expectMessage(t, uc, "USER")
	uc.WriteMessage(&irc.Message{
		Prefix:  testServerPrefix,
		Command: "CAP",
		Params:  []string{"*", "LS", "batch labeled-response message-tags"},
	})
	req := expectMessage(t, uc, "CAP")
	if len(req.Params) < 2 || req.Params[0] != "REQ" {
		t.Fatalf("invalid CAP REQ: got: %v", req)
	}
	uc.WriteMessage(&irc.Message{
		Prefix:  testServerPrefix,
		Command: "CAP",
		Params:  []string{"*", "ACK", req.Params[1]},
	})
	nick := testUsername
	for _, msg := range []*irc.Message{
		{Command: irc.RPL_WELCOME, Params: []string{nick, "Welcome!"}},
		{Command: irc.RPL_YOURHOST, Params: []string{nick, "Your host is soju-test-server"}},
		{Command: irc.RPL_CREATED, Params: []string{nick, "Who cares when the server was created?"}},
		{Command: irc.RPL_MYINFO, Params: []string{nick, testServerPrefix.Name, "soju", "aiwroO", "OovaimnqpsrtklbeI"}},
		{Command: irc.ERR_NOMOTD, Params: []string{nick, "No MOTD"}},
	} {
		msg.Prefix = testServerPrefix
		uc.WriteMessage(msg)
	}

	return &labeledResponseTest{t: t, srv: srv, network: network, uc: uc}
}

// connect registers a new downstream connection with labeled-response
// enabled.
func (lt *labeledResponseTest) connect() ircConn {
	t := lt.t
	dc := createTestDownstream(t, lt.srv)
	t.Cleanup(func() { dc.Close() })
	registerDownstreamConn(t, dc, lt.network)
	// labeled-response is only available once bound to an upstream which
	// supports it
	dc.WriteMessage(&irc.Message{Command: "CAP", Params: []string{"REQ", "batch labeled-response message-tags"}})
	if msg := expectMessageSkipping(t, dc, "CAP"); len(msg.Params) < 2 || msg.Params[1] != "ACK" {
		t.Fatalf("expected CAP ACK, got: %v", msg)
	}
	return dc
}

// send sends a command downstream, optionally labeled, and returns the label
// soju forwarded upstream.
func (lt *labeledResponseTest) send(dc ircConn, label string, cmd string, params ...string) string {
	t := lt.t
	msg := &irc.Message{Command: cmd, Params: params}
	if label != "" {
		msg.Tags = irc.Tags{"label": label}
	}
	dc.WriteMessage(msg)
	msg = expectMessageSkipping(t, lt.uc, cmd)
	upstreamLabel := msg.Tags["label"]
	if upstreamLabel == "" {
		t.Fatalf("upstream message is missing a label: %v", msg)
	}
	if len(upstreamLabel) > maxLabelLen {
		t.Fatalf("upstream label too long (%v bytes): %q", len(upstreamLabel), upstreamLabel)
	}
	if label != "" && strings.Contains(upstreamLabel, label) {
		t.Fatalf("downstream label %q should not be forwarded upstream, got %q", label, upstreamLabel)
	}
	return upstreamLabel
}

// reply sends a message from upstream.
func (lt *labeledResponseTest) reply(tags irc.Tags, cmd string, params ...string) {
	lt.uc.WriteMessage(&irc.Message{
		Tags:    tags,
		Prefix:  testServerPrefix,
		Command: cmd,
		Params:  params,
	})
}

// expectNoLabel sends a sentinel NOTICE from upstream, and checks that none
// of the messages received by dc before it are labeled.
func (lt *labeledResponseTest) expectNoLabel(dc ircConn) {
	t := lt.t
	lt.reply(nil, "NOTICE", testUsername, "sentinel")
	for {
		msg, err := dc.ReadMessage()
		if err != nil {
			t.Fatalf("failed to read IRC message: %v", err)
		}
		if _, ok := msg.Tags["label"]; ok {
			t.Fatalf("unexpected labeled message: %v", msg)
		}
		if msg.Command == "NOTICE" && len(msg.Params) > 1 && msg.Params[1] == "sentinel" {
			return
		}
	}
}

// expectReleased checks that an upstream label is no longer associated with
// a downstream label.
func (lt *labeledResponseTest) expectReleased(dc ircConn, upstreamLabel string) {
	// An ACK for a known label is forwarded downstream as a labeled ACK
	lt.reply(irc.Tags{"label": upstreamLabel}, "ACK")
	lt.expectNoLabel(dc)
}

func expectLabel(t *testing.T, msg *irc.Message, label string) {
	if got := msg.Tags["label"]; got != label {
		t.Fatalf("invalid label: want %q, got: %v", label, msg)
	}
}

// expectLabeledBatch reads a labeled-response batch from dc and returns the
// messages it contains.
func expectLabeledBatch(t *testing.T, dc ircConn, label string) []*irc.Message {
	msg := expectMessageSkipping(t, dc, "BATCH")
	expectLabel(t, msg, label)
	if len(msg.Params) < 2 || msg.Params[1] != "labeled-response" {
		t.Fatalf("invalid BATCH start: %v", msg)
	}
	ref := strings.TrimPrefix(msg.Params[0], "+")
	var msgs []*irc.Message
	for {
		msg, err := dc.ReadMessage()
		if err != nil {
			t.Fatalf("failed to read IRC message: %v", err)
		}
		if msg.Command == "BATCH" {
			if msg.Params[0] != "-"+ref {
				t.Fatalf("invalid BATCH end: want %q, got %v", "-"+ref, msg)
			}
			return msgs
		}
		if msg.Tags["batch"] != ref {
			t.Fatalf("message outside of batch %q: %v", ref, msg)
		}
		msgs = append(msgs, msg)
	}
}

func TestServer_labeledResponse(t *testing.T) {
	nick := testUsername

	t.Run("single", func(t *testing.T) {
		lt := newLabeledResponseTest(t)
		dc := lt.connect()
		l := lt.send(dc, "short", "FOO", "bar")
		lt.reply(irc.Tags{"label": l}, irc.ERR_UNKNOWNCOMMAND, nick, "FOO", "Unknown command")
		expectLabel(t, expectMessageSkipping(t, dc, irc.ERR_UNKNOWNCOMMAND), "short")
		lt.expectReleased(dc, l)
	})

	t.Run("ack", func(t *testing.T) {
		lt := newLabeledResponseTest(t)
		dc := lt.connect()
		label := strings.Repeat("a", maxLabelLen)
		l := lt.send(dc, label, "FOO", "bar")
		lt.reply(irc.Tags{"label": l}, "ACK")
		expectLabel(t, expectMessageSkipping(t, dc, "ACK"), label)
		lt.expectReleased(dc, l)
	})

	t.Run("batch", func(t *testing.T) {
		lt := newLabeledResponseTest(t)
		dc := lt.connect()
		label := strings.Repeat("b", maxLabelLen)
		l := lt.send(dc, label, "FOO", "bar")
		lt.reply(irc.Tags{"label": l}, "BATCH", "+xyz", "labeled-response")
		lt.reply(irc.Tags{"batch": "xyz"}, "NOTICE", nick, "one")
		lt.reply(irc.Tags{"batch": "xyz"}, "NOTICE", nick, "two")
		lt.reply(nil, "BATCH", "-xyz")

		msgs := expectLabeledBatch(t, dc, label)
		if len(msgs) != 2 || msgs[0].Params[1] != "one" || msgs[1].Params[1] != "two" {
			t.Fatalf("invalid batch contents: %v", msgs)
		}
		lt.expectReleased(dc, l)
	})

	t.Run("out-of-order", func(t *testing.T) {
		lt := newLabeledResponseTest(t)
		dc := lt.connect()
		labels := []string{"first", "second", "third"}
		var upstreamLabels []string
		for _, label := range labels {
			upstreamLabels = append(upstreamLabels, lt.send(dc, label, "FOO", label))
		}
		for i := len(labels) - 1; i >= 0; i-- {
			lt.reply(irc.Tags{"label": upstreamLabels[i]}, irc.ERR_UNKNOWNCOMMAND, nick, "FOO", labels[i])
		}
		for i := len(labels) - 1; i >= 0; i-- {
			msg := expectMessageSkipping(t, dc, irc.ERR_UNKNOWNCOMMAND)
			expectLabel(t, msg, labels[i])
			if msg.Params[2] != labels[i] {
				t.Fatalf("reply routed with the wrong label: %v", msg)
			}
		}
	})

	t.Run("nested-batch", func(t *testing.T) {
		lt := newLabeledResponseTest(t)
		dc := lt.connect()
		l := lt.send(dc, "nested", "FOO", "bar")
		// labeled batch inside an unlabeled batch
		lt.reply(nil, "BATCH", "+outer", "example.org/unlabeled")
		lt.reply(irc.Tags{"label": l, "batch": "outer"}, "BATCH", "+inner", "labeled-response")
		lt.reply(irc.Tags{"batch": "inner"}, "NOTICE", nick, "one")
		lt.reply(nil, "BATCH", "-inner")
		lt.reply(nil, "BATCH", "-outer")

		msgs := expectLabeledBatch(t, dc, "nested")
		if len(msgs) != 1 || msgs[0].Params[1] != "one" {
			t.Fatalf("invalid batch contents: %v", msgs)
		}
		lt.expectReleased(dc, l)
	})

	t.Run("invalid-batch", func(t *testing.T) {
		lt := newLabeledResponseTest(t)
		dc := lt.connect()
		l := lt.send(dc, "invalid", "FOO", "bar")
		// references a batch which was never opened: the label is released
		lt.reply(irc.Tags{"label": l, "batch": "unknown"}, "NOTICE", nick, "oops")
		lt.expectReleased(dc, l)
	})

	t.Run("unlabeled-routing", func(t *testing.T) {
		lt := newLabeledResponseTest(t)
		dc1 := lt.connect()
		dc2 := lt.connect()
		// soju labels commands upstream even when the downstream didn't, to
		// route the response to the right downstream only
		l := lt.send(dc1, "", "FOO", "bar")
		lt.reply(irc.Tags{"label": l}, irc.ERR_UNKNOWNCOMMAND, nick, "FOO", "Unknown command")
		lt.reply(nil, "NOTICE", nick, "sentinel")

		msg := expectMessageSkipping(t, dc1, irc.ERR_UNKNOWNCOMMAND)
		expectLabel(t, msg, "")

		// dc2 must not receive the reply
		for {
			msg, err := dc2.ReadMessage()
			if err != nil {
				t.Fatalf("failed to read IRC message: %v", err)
			}
			if msg.Command == irc.ERR_UNKNOWNCOMMAND {
				t.Fatalf("reply routed to the wrong downstream: %v", msg)
			}
			if msg.Command == "NOTICE" && msg.Params[1] == "sentinel" {
				break
			}
		}
	})

	t.Run("pending-command", func(t *testing.T) {
		lt := newLabeledResponseTest(t)
		dc := lt.connect()
		l := lt.send(dc, "whois", "WHOIS", "someone")
		lt.reply(irc.Tags{"label": l}, "BATCH", "+w", "labeled-response")
		lt.reply(irc.Tags{"batch": "w"}, irc.RPL_WHOISUSER, nick, "someone", "user", "host", "*", "Someone")
		lt.reply(irc.Tags{"batch": "w"}, irc.RPL_ENDOFWHOIS, nick, "someone", "End of /WHOIS list")
		lt.reply(nil, "BATCH", "-w")

		msgs := expectLabeledBatch(t, dc, "whois")
		if len(msgs) != 2 || msgs[0].Command != irc.RPL_WHOISUSER || msgs[1].Command != irc.RPL_ENDOFWHOIS {
			t.Fatalf("invalid batch contents: %v", msgs)
		}
		lt.expectReleased(dc, l)
	})
}

func TestUpstreamConn_expirePendingLabels(t *testing.T) {
	now := time.Now()
	old := now.Add(-2 * pendingLabelTimeout)
	uc := &upstreamConn{
		pendingLabels: map[string]pendingLabel{
			"fresh":      {downstreamID: 1, createdAt: now},
			"stale":      {downstreamID: 1, createdAt: old},
			"open-batch": {downstreamID: 1, createdAt: old},
		},
		batches: map[string]upstreamBatch{
			"b": {Type: "labeled-response", Label: "open-batch"},
		},
	}
	uc.expirePendingLabels(now)

	for label, want := range map[string]bool{"fresh": true, "stale": false, "open-batch": true} {
		if _, ok := uc.pendingLabels[label]; ok != want {
			t.Errorf("label %q: want present = %v, got %v", label, want, ok)
		}
	}
}
