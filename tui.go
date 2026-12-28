package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

// Minimal TUI with no extra dependencies: arrow keys / j / k / number
// keys to choose, Enter to confirm, Esc to cancel. Works on a narrow
// Termux screen (no arrows on many phone keyboards, hence numbers).

var errTUICancel = errors.New("已取消")

type tui struct {
	in    *bufio.Reader
	out   io.Writer
	width int
}

func newTUI(in io.Reader, out io.Writer) *tui {
	width := 80
	if f, ok := out.(*os.File); ok {
		if w, _, err := term.GetSize(int(f.Fd())); err == nil && w > 20 {
			width = w
		}
	}
	return &tui{in: bufio.NewReader(in), out: out, width: width}
}

func (t *tui) line(s string) {
	fmt.Fprint(t.out, truncateRunes(s, t.width)+"\r\n")
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n < 2 {
		return string(r[:n])
	}
	return string(r[:n-1]) + "…"
}

// readKey returns "up"/"down"/"enter"/"esc"/"backspace"/"ctrlc" or the
// typed rune as a string.
func (t *tui) readKey() (string, error) {
	b, err := t.in.ReadByte()
	if err != nil {
		return "", err
	}
	switch b {
	case 3: // Ctrl-C
		return "ctrlc", nil
	case '\r', '\n':
		return "enter", nil
	case 0x7f, 0x08:
		return "backspace", nil
	case 0x1b:
		// Escape sequence or bare Esc. Peek without blocking forever:
		// in raw mode the rest of the sequence is already buffered.
		if t.in.Buffered() == 0 {
			return "esc", nil
		}
		b2, err := t.in.ReadByte()
		if err != nil || b2 != '[' {
			return "esc", nil
		}
		b3, err := t.in.ReadByte()
		if err != nil {
			return "esc", nil
		}
		switch b3 {
		case 'A':
			return "up", nil
		case 'B':
			return "down", nil
		case 'C':
			return "right", nil
		case 'D':
			return "left", nil
		}
		return "esc", nil
	default:
		if b < 0x80 {
			return string([]byte{b}), nil
		}
		// UTF-8 multibyte rune.
		buf := []byte{b}
		for !utf8.FullRune(buf) && len(buf) < 4 {
			c, err := t.in.ReadByte()
			if err != nil {
				break
			}
			buf = append(buf, c)
		}
		return string(buf), nil
	}
}

// selectOne shows a menu and returns the chosen index.
func (t *tui) selectOne(title string, options []string, def int) (int, error) {
	if def < 0 || def >= len(options) {
		def = 0
	}
	cur := def
	render := func(first bool) {
		if !first {
			// Move up over title + hint + options and redraw.
			fmt.Fprintf(t.out, "\x1b[%dA", len(options)+2)
		}
		t.line(title)
		t.line("  ↑↓/j/k 或数字键选择，Enter 确认，Esc 取消")
		for i, opt := range options {
			marker := "  "
			if i == cur {
				marker = "> "
			}
			t.line(fmt.Sprintf("%s%d. %s", marker, i+1, opt))
		}
	}
	render(true)
	for {
		key, err := t.readKey()
		if err != nil {
			return 0, err
		}
		switch {
		case key == "up" || key == "k":
			cur = (cur - 1 + len(options)) % len(options)
		case key == "down" || key == "j":
			cur = (cur + 1) % len(options)
		case key == "enter":
			return cur, nil
		case key == "esc" || key == "q" || key == "ctrlc":
			return 0, errTUICancel
		case len(key) == 1 && key[0] >= '1' && key[0] <= '9':
			if n := int(key[0] - '1'); n < len(options) {
				cur = n
			}
		default:
			continue
		}
		render(false)
	}
}

// input reads one line of text with a default. Enter alone = default.
func (t *tui) input(label, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(t.out, "%s [%s]: ", label, def)
	} else {
		fmt.Fprintf(t.out, "%s: ", label)
	}
	var buf []rune
	for {
		key, err := t.readKey()
		if err != nil {
			return "", err
		}
		switch key {
		case "enter":
			fmt.Fprint(t.out, "\r\n")
			if s := strings.TrimSpace(string(buf)); s != "" {
				return s, nil
			}
			return def, nil
		case "esc", "ctrlc":
			fmt.Fprint(t.out, "\r\n")
			return "", errTUICancel
		case "backspace":
			if len(buf) > 0 {
				buf = buf[:len(buf)-1]
				fmt.Fprint(t.out, "\b \b")
			}
		case "up", "down", "left", "right":
			// ignore arrows while typing
		default:
			buf = append(buf, []rune(key)...)
			fmt.Fprint(t.out, key)
		}
	}
}

// confirm is a yes/no menu.
func (t *tui) confirm(title string, defYes bool) (bool, error) {
	def := 1
	if defYes {
		def = 0
	}
	i, err := t.selectOne(title, []string{"是", "否"}, def)
	return i == 0, err
}
