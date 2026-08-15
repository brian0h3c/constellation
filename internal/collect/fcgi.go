package collect

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Minimal FastCGI responder client. PHP-FPM exposes its status page over the
// same socket nginx uses, so reading it directly means the user does not have
// to publish a status route through their web server first.

const (
	fcgiVersion      = 1
	fcgiBeginRequest = 1
	fcgiEndRequest   = 3
	fcgiParams       = 4
	fcgiStdin        = 5
	fcgiStdout       = 6
	fcgiStderr       = 7
	fcgiResponder    = 1
)

func fcgiRequest(ctx context.Context, address, statusPath, query string) ([]byte, error) {
	network, addr := "unix", address
	if !strings.HasPrefix(address, "/") {
		network = "tcp"
	}

	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	_ = conn.SetDeadline(deadline)

	const reqID uint16 = 1

	body := make([]byte, 8)
	binary.BigEndian.PutUint16(body[0:2], fcgiResponder)
	if err := writeRecord(conn, fcgiBeginRequest, reqID, body); err != nil {
		return nil, err
	}

	params := map[string]string{
		"GATEWAY_INTERFACE": "CGI/1.1",
		"REQUEST_METHOD":    "GET",
		"SCRIPT_NAME":       statusPath,
		"SCRIPT_FILENAME":   statusPath,
		"REQUEST_URI":       statusPath + "?" + query,
		"QUERY_STRING":      query,
		"SERVER_PROTOCOL":   "HTTP/1.1",
		"SERVER_SOFTWARE":   "constellation",
		"REMOTE_ADDR":       "127.0.0.1",
	}
	if err := writeRecord(conn, fcgiParams, reqID, encodeParams(params)); err != nil {
		return nil, err
	}
	if err := writeRecord(conn, fcgiParams, reqID, nil); err != nil {
		return nil, err
	}
	if err := writeRecord(conn, fcgiStdin, reqID, nil); err != nil {
		return nil, err
	}

	var stdout bytes.Buffer
	header := make([]byte, 8)
	for {
		if _, err := io.ReadFull(conn, header); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		recType := header[1]
		length := binary.BigEndian.Uint16(header[4:6])
		padding := int(header[6])

		content := make([]byte, int(length)+padding)
		if _, err := io.ReadFull(conn, content); err != nil {
			return nil, err
		}
		content = content[:length]

		switch recType {
		case fcgiStdout:
			stdout.Write(content)
		case fcgiEndRequest:
			return splitBody(stdout.Bytes()), nil
		case fcgiStderr:
			// PHP-FPM reports pool errors here; the status body still arrives on stdout.
		}
	}

	return splitBody(stdout.Bytes()), nil
}

// splitBody drops the CGI headers that precede the payload.
func splitBody(response []byte) []byte {
	if i := bytes.Index(response, []byte("\r\n\r\n")); i >= 0 {
		return response[i+4:]
	}
	if i := bytes.Index(response, []byte("\n\n")); i >= 0 {
		return response[i+2:]
	}
	return response
}

func writeRecord(w io.Writer, recType byte, reqID uint16, content []byte) error {
	if len(content) > 65535 {
		return fmt.Errorf("fastcgi record too large: %d bytes", len(content))
	}
	header := []byte{
		fcgiVersion, recType,
		byte(reqID >> 8), byte(reqID),
		byte(len(content) >> 8), byte(len(content)),
		0, 0,
	}
	if _, err := w.Write(header); err != nil {
		return err
	}
	if len(content) == 0 {
		return nil
	}
	_, err := w.Write(content)
	return err
}

func encodeParams(params map[string]string) []byte {
	var buf bytes.Buffer
	for name, value := range params {
		writeLength(&buf, len(name))
		writeLength(&buf, len(value))
		buf.WriteString(name)
		buf.WriteString(value)
	}
	return buf.Bytes()
}

// Lengths under 128 use one byte; longer ones use four with the high bit set.
func writeLength(buf *bytes.Buffer, n int) {
	if n < 128 {
		buf.WriteByte(byte(n))
		return
	}
	buf.WriteByte(byte(n>>24) | 0x80)
	buf.WriteByte(byte(n >> 16))
	buf.WriteByte(byte(n >> 8))
	buf.WriteByte(byte(n))
}
