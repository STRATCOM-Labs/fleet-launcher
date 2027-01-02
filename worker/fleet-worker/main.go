// The HOME supervisor owns authorization, deadlines and independent evidence.
// The worker uses one process and the original standard input and output.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"unicode/utf8"
)

const (
	maxFrame = 256
	maxReply = 4096
)

var errFrame = errors.New("invalid stdio frame")

type challengeFrame struct {
	Version   int    `json:"version"`
	Kind      string `json:"kind"`
	Challenge string `json:"challenge"`
}

type syntheticTask struct {
	Version    int    `json:"version"`
	Kind       string `json:"kind"`
	Capability string `json:"capability"`
	Sample     int    `json:"sample"`
}

type taskFrame struct {
	Version int           `json:"version"`
	Kind    string        `json:"kind"`
	Binding string        `json:"binding"`
	Task    syntheticTask `json:"task"`
}

type bindingFrame struct {
	Version int    `json:"version"`
	Kind    string `json:"kind"`
	Binding string `json:"binding"`
}

type replyFrame struct {
	Version int    `json:"version"`
	Kind    string `json:"kind"`
	Binding string `json:"binding"`
	Bytes   int    `json:"bytes"`
}

func pin(value string) bool {
	if len(value) != 64 {
		return false
	}
	nonzero := false
	for i := 0; i < len(value); i++ {
		b := value[i]
		if (b < '0' || b > '9') && (b < 'a' || b > 'f') {
			return false
		}
		nonzero = nonzero || b != '0'
	}
	return nonzero
}

func readFrame(input *bufio.Reader, target any) error {
	line, err := input.ReadSlice('\n')
	if err != nil {
		return errFrame
	}
	body := line[:len(line)-1]
	for _, b := range body {
		if b < ' ' || b > '~' {
			return errFrame
		}
	}
	if err := json.Unmarshal(body, target); err != nil {
		return errFrame
	}
	canonical, err := json.Marshal(target)
	if err != nil || !bytes.Equal(body, canonical) {
		return errFrame
	}
	return nil
}

func writeFrames(output io.Writer, frames ...any) error {
	var wire []byte
	for _, frame := range frames {
		body, err := json.Marshal(frame)
		if err != nil || len(body) >= maxFrame {
			return errFrame
		}
		wire = append(wire, body...)
		wire = append(wire, '\n')
	}
	count, err := output.Write(wire)
	if err == nil && count != len(wire) {
		return io.ErrShortWrite
	}
	return err
}

func run(in io.Reader, out io.Writer) error {
	input := bufio.NewReaderSize(in, maxFrame)
	var challenge challengeFrame
	if readFrame(input, &challenge) != nil || challenge.Version != 1 ||
		challenge.Kind != "challenge" || !pin(challenge.Challenge) {
		return errFrame
	}
	if err := writeFrames(out, challengeFrame{Version: 1, Kind: "ready", Challenge: challenge.Challenge}); err != nil {
		return err
	}

	var assignment taskFrame
	if readFrame(input, &assignment) != nil || assignment.Version != 1 ||
		assignment.Kind != "task" || !pin(assignment.Binding) {
		return errFrame
	}
	task := assignment.Task
	if task.Version != 1 || task.Kind != "synthetic" ||
		(task.Capability != "review" && task.Capability != "propose") ||
		task.Sample < 0 || task.Sample > 65535 {
		return errFrame
	}

	binding := assignment.Binding
	if err := writeFrames(out,
		bindingFrame{Version: 1, Kind: "pickup", Binding: binding},
		bindingFrame{Version: 1, Kind: "request", Binding: binding},
	); err != nil {
		return err
	}

	var reply replyFrame
	if readFrame(input, &reply) != nil || reply.Version != 1 || reply.Kind != "reply" ||
		reply.Binding != binding || reply.Bytes < 1 || reply.Bytes > maxReply {
		return errFrame
	}
	var text [maxReply]byte
	payload := text[:reply.Bytes]
	if _, err := io.ReadFull(input, payload); err != nil || !utf8.Valid(payload) {
		return errFrame
	}
	return writeFrames(out, bindingFrame{Version: 1, Kind: "complete", Binding: binding})
}

func main() {
	if len(os.Args) != 2 || os.Args[1] != "--stdio-v1" || run(os.Stdin, os.Stdout) != nil {
		os.Exit(2)
	}
}
