package cli

import (
	"io"
	"os"
	"regexp"
	"strings"
)

// ANSI color codes styled for Kali Linux terminals (legible on both dark and light themes).
const (
	ansiReset   = "\033[0m"
	ansiBold    = "\033[1m"
	ansiDim     = "\033[2m"
	ansiBlue    = "\033[1;38;5;39m" // Bold Kali Blue for main titles
	ansiCyan    = "\033[1;36m"      // Bold Cyan for section headers
	ansiGreen   = "\033[1;32m"      // Bold Green for command names
	ansiYellow  = "\033[33m"        // Yellow for flags (--flag, -f)
	ansiMagenta = "\033[38;5;141m"  // Soft Magenta for <placeholder> arguments
)

var (
	reFlagToken  = regexp.MustCompile(`(^|[\s\[\(|])(--[a-zA-Z0-9][a-zA-Z0-9\-]*|-[a-zA-Z])\b`)
	reAngleToken = regexp.MustCompile(`<[^>]+>`)
	reCmdLine    = regexp.MustCompile(`^(\s{2})([a-z][a-z0-9\-|/\s]*?)(\s{2,})(.*)$`)
)

// shouldColorize reports whether the output stream supports ANSI colors:
//   - Disabled when NO_COLOR, --no-color, or TERM=dumb is present
//   - Enabled automatically on interactive terminals (TTY) or when --color is passed
func shouldColorize(w io.Writer, forceColor, disableColor bool) bool {
	if disableColor {
		return false
	}
	if forceColor {
		return true
	}
	if os.Getenv("NO_COLOR") != "" || strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

// extractColorFlags αφαιρεί τα flags --color / --no-color πριν το subcommand parsing,
// σταματώντας αυστηρά στο "--" ώστε να μην αλλοιώνονται τα ορίσματα του `rakos run -- <cmd>`.
func extractColorFlags(args []string) (forceColor bool, disableColor bool, rest []string) {
	for i, a := range args {
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		switch a {
		case "--color", "--color=always":
			forceColor = true
		case "--no-color", "--color=never":
			disableColor = true
		case "--color=auto":
			// Default TTY behavior
		default:
			rest = append(rest, a)
		}
	}
	return forceColor, disableColor, rest
}

// ColorizeHelpText applies ANSI syntax highlighting to --help output when enabled.
func ColorizeHelpText(text string, enabled bool) string {
	if !enabled {
		return text
	}

	lines := strings.Split(text, "\n")
	out := make([]string, 0, len(lines))

	for idx, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			out = append(out, line)
			continue
		}

		// 1. Main banner title on the first line ("Rakos — ...")
		if idx == 0 && strings.HasPrefix(trimmed, "Rakos ") {
			out = append(out, ansiBlue+line+ansiReset)
			continue
		}

		// 2. "Usage: ..." lines
		if strings.HasPrefix(trimmed, "Usage:") {
			rest := strings.TrimPrefix(line, "Usage:")
			rest = highlightInlineTokens(rest)
			out = append(out, ansiCyan+"Usage:"+ansiReset+ansiBold+rest+ansiReset)
			continue
		}

		// 3. Section headers (unindented lines ending with ':')
		if !strings.HasPrefix(line, " ") && strings.HasSuffix(trimmed, ":") {
			out = append(out, ansiCyan+line+ansiReset)
			continue
		}

		// 4. Two-space indented command table rows: "  init [dir] [--agy]    Description..."
		if m := reCmdLine.FindStringSubmatch(line); m != nil {
			indent, leftCol, gap, desc := m[1], m[2], m[3], m[4]
			coloredLeft := colorizeCommandColumn(leftCol)
			coloredDesc := highlightInlineTokens(desc)
			out = append(out, indent+coloredLeft+gap+coloredDesc)
			continue
		}

		// 5. Example command lines starting with "  rakos ", "  mktarget ", "  settarget ", "  lstargets", etc.
		if strings.HasPrefix(line, "  rakos ") || strings.HasPrefix(line, "  mktarget ") ||
			strings.HasPrefix(line, "  settarget ") || strings.HasPrefix(line, "  lstargets") {
			out = append(out, colorizeExampleLine(line))
			continue
		}

		// 6. Remaining lines (e.g., flag descriptions or explanatory text)
		out = append(out, highlightInlineTokens(line))
	}

	return strings.Join(out, "\n")
}

func colorizeCommandColumn(col string) string {
	// Split the command prefix (e.g. "add identity" or "status / hosts / pivots") from flags/args.
	parts := strings.Fields(col)
	if len(parts) == 0 {
		return col
	}

	// If it starts with a flag (e.g. "--port <int>"), highlight as flag + placeholder.
	if strings.HasPrefix(parts[0], "-") {
		return highlightInlineTokens(col)
	}

	// Find where arguments or flags begin ([...], <...>, --...).
	splitIdx := len(col)
	for i := 0; i < len(col); i++ {
		ch := col[i]
		if ch == '[' || ch == '<' || (ch == '-' && i > 0 && col[i-1] == ' ') {
			splitIdx = i
			break
		}
	}

	cmdPart := col[:splitIdx]
	argPart := col[splitIdx:]
	return ansiGreen + cmdPart + ansiReset + highlightInlineTokens(argPart)
}

func colorizeExampleLine(line string) string {
	// If an inline description follows after 2+ spaces, highlight the command separately.
	if m := reCmdLine.FindStringSubmatch(line); m != nil {
		return m[1] + ansiGreen + highlightInlineTokens(m[2]) + ansiReset + m[3] + ansiDim + m[4] + ansiReset
	}
	return ansiGreen + highlightInlineTokens(line) + ansiReset
}

func highlightInlineTokens(s string) string {
	s = reAngleToken.ReplaceAllStringFunc(s, func(tok string) string {
		return ansiMagenta + tok + ansiReset
	})
	s = reFlagToken.ReplaceAllString(s, "${1}"+ansiYellow+"${2}"+ansiReset)
	return s
}
