package io_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/redpanda-data/benthos/v4/internal/component/input"
	bio "github.com/redpanda-data/benthos/v4/internal/impl/io"
	"github.com/redpanda-data/benthos/v4/internal/manager/mock"
	"github.com/redpanda-data/benthos/v4/public/service"
)

const limitsTestInput = "http_server_limits_test_mw"

func init() {
	// The middleware admits requests carrying X-Allow: yes and tags them.
	bio.RegisterCustomHTTPServerInput(limitsTestInput, func(*service.ParsedConfig) (bio.HTTPInputMiddlewareMeta, error) {
		return func(r *http.Request) (map[string]any, error) {
			if r.Header.Get("X-Allow") != "yes" {
				return nil, errors.New("not allowed")
			}
			return map[string]any{"mw_source": "trusted"}, nil
		}, nil
	}, nil)
}

func startLimitsInput(t *testing.T, extra string) (input.Streamed, int) {
	t.Helper()
	port := getFreePort(t)
	conf := parseYAMLInputConf(t, `
`+limitsTestInput+`:
  address: 127.0.0.1:%v
  path: /post
  ws_path: /ws
  timeout: 2s
`+extra, port)
	in, err := mock.NewManager().NewInput(conf)
	require.NoError(t, err)
	t.Cleanup(func() {
		in.TriggerStopConsuming()
		ctx, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		_ = in.WaitForClose(ctx)
	})
	require.Eventually(t, func() bool {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}, 2*time.Second, 20*time.Millisecond)
	return in, port
}

func ackNext(t *testing.T, in input.Streamed) [][]byte {
	t.Helper()
	select {
	case tran := <-in.TransactionChan():
		require.NoError(t, tran.Ack(t.Context(), nil))
		out := [][]byte{}
		for _, p := range tran.Payload {
			out = append(out, p.AsBytes())
			assert.Equal(t, "trusted", p.MetaGetStr("mw_source"))
		}
		return out
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for message")
	}
	return nil
}

// A refused request is answered before its body is read: a body that never
// arrives must not hold the handler.
func TestHTTPServerMiddlewareRunsBeforeBodyRead(t *testing.T) {
	_, port := startLimitsInput(t, "")

	pr, pw := io.Pipe()
	defer pw.Close()
	req, err := http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d/post", port), pr)
	require.NoError(t, err)
	req.ContentLength = 1 << 20

	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- result{err: err}
			return
		}
		_ = resp.Body.Close()
		done <- result{code: resp.StatusCode}
	}()

	select {
	case res := <-done:
		require.NoError(t, res.err)
		assert.Equal(t, http.StatusBadRequest, res.code)
	case <-time.After(3 * time.Second):
		t.Fatal("refused request waited for its body")
	}
}

func TestHTTPServerMaxBodyBytes(t *testing.T) {
	in, port := startLimitsInput(t, "  max_body_bytes: 16\n")
	url := fmt.Sprintf("http://127.0.0.1:%d/post", port)

	post := func(body []byte) int {
		req, err := http.NewRequest("POST", url, bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("X-Allow", "yes")
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	assert.Equal(t, http.StatusRequestEntityTooLarge, post(bytes.Repeat([]byte("a"), 17)))

	codeCh := make(chan int, 1)
	go func() { codeCh <- post(bytes.Repeat([]byte("b"), 16)) }()
	assert.Equal(t, [][]byte{bytes.Repeat([]byte("b"), 16)}, ackNext(t, in))
	assert.Equal(t, http.StatusOK, <-codeCh)
}

func TestHTTPServerMaxBodyBytesMultipart(t *testing.T) {
	_, port := startLimitsInput(t, "  max_body_bytes: 64\n")
	body := "--x\r\nContent-Type: text/plain\r\n\r\n" + strings.Repeat("a", 200) + "\r\n--x--\r\n"
	req, err := http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d/post", port), strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("X-Allow", "yes")
	req.Header.Set("Content-Type", "multipart/mixed; boundary=x")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
}

func TestHTTPServerReadHeaderTimeout(t *testing.T) {
	_, port := startLimitsInput(t, "  read_header_timeout: 200ms\n")

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("POST /post HTTP/1.1\r\nHost: x\r\n"))
	require.NoError(t, err)

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
	start := time.Now()
	_, err = bufio.NewReader(conn).ReadByte()
	// The server closes the connection (EOF), possibly after a 408.
	if err == nil {
		_, err = io.Copy(io.Discard, conn)
	}
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		t.Fatal("server kept a connection with unfinished headers open")
	}
	assert.Less(t, time.Since(start), 2*time.Second)
}

func TestHTTPServerReadTimeout(t *testing.T) {
	_, port := startLimitsInput(t, "  read_timeout: 300ms\n")

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	require.NoError(t, err)
	defer conn.Close()
	// Headers complete, body trickles and never finishes.
	_, err = conn.Write([]byte("POST /post HTTP/1.1\r\nHost: x\r\nX-Allow: yes\r\nContent-Length: 100\r\n\r\nab"))
	require.NoError(t, err)

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
	start := time.Now()
	_, err = io.Copy(io.Discard, conn)
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		t.Fatal("server kept a slow-body connection open")
	}
	assert.Less(t, time.Since(start), 2*time.Second)
}

func TestHTTPServerWebsocketRunsMiddleware(t *testing.T) {
	in, port := startLimitsInput(t, "  max_body_bytes: 16\n")
	url := fmt.Sprintf("ws://127.0.0.1:%d/ws", port)

	_, resp, err := websocket.DefaultDialer.Dial(url, nil)
	require.Error(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	client, _, err := websocket.DefaultDialer.Dial(url, http.Header{"X-Allow": []string{"yes"}})
	require.NoError(t, err)
	defer client.Close()

	require.NoError(t, client.WriteMessage(websocket.BinaryMessage, []byte("hello")))
	assert.Equal(t, [][]byte{[]byte("hello")}, ackNext(t, in))

	// Over the cap: the server drops the connection.
	require.NoError(t, client.WriteMessage(websocket.BinaryMessage, bytes.Repeat([]byte("z"), 17)))
	require.NoError(t, client.SetReadDeadline(time.Now().Add(2*time.Second)))
	_, _, err = client.ReadMessage()
	require.Error(t, err)
	var nerr net.Error
	assert.False(t, errors.As(err, &nerr) && nerr.Timeout(), "connection stayed open: %v", err)
}
