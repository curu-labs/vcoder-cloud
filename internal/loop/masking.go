package loop

import (
	"fmt"
	"strings"

	"github.com/curu-labs/vcoder-cloud/internal/session"
)

const (
	defaultKeepRecentEntries   = 8
	defaultStaleMaskCharThresh = 4000
	staleMaskHeadLines         = 20
	staleMaskTailLines         = 20
	staleMaskEdgeMaxChars      = 1200
)

// MaskStaleObservations returns a shallow-copied message view where large `tool_result`
// payloads older than `keepRecentEntries` are deterministically folded to head/tail
// excerpts. Persisted entries in `session.Store` remain untouched for UI history and audit.
func MaskStaleObservations(chain []session.Entry, keepRecentEntries, charThreshold int) []session.Entry {
	if len(chain) == 0 {
		return chain
	}
	if keepRecentEntries <= 0 {
		keepRecentEntries = defaultKeepRecentEntries
	}
	if charThreshold <= 0 {
		charThreshold = defaultStaleMaskCharThresh
	}
	cutoff := len(chain) - keepRecentEntries
	if cutoff <= 0 {
		return chain
	}

	var out []session.Entry
	for i := 0; i < len(chain); i++ {
		if i >= cutoff {
			if out != nil {
				out = append(out, chain[i])
			}
			continue
		}
		entry := chain[i]
		var mutatedBlocks []session.ContentBlock
		for j, blk := range entry.Blocks {
			if blk.Type != "tool_result" || len(blk.Content) <= charThreshold {
				if mutatedBlocks != nil {
					mutatedBlocks = append(mutatedBlocks, blk)
				}
				continue
			}
			folded, changed := foldToolOutput(blk.Content)
			if !changed {
				if mutatedBlocks != nil {
					mutatedBlocks = append(mutatedBlocks, blk)
				}
				continue
			}
			if mutatedBlocks == nil {
				mutatedBlocks = make([]session.ContentBlock, j, len(entry.Blocks))
				copy(mutatedBlocks, entry.Blocks[:j])
			}
			masked := blk
			masked.Content = folded
			mutatedBlocks = append(mutatedBlocks, masked)
		}
		if mutatedBlocks != nil {
			if out == nil {
				out = make([]session.Entry, i, len(chain))
				copy(out, chain[:i])
			}
			copiedEntry := entry
			copiedEntry.Blocks = mutatedBlocks
			out = append(out, copiedEntry)
		} else if out != nil {
			out = append(out, entry)
		}
	}

	if out == nil {
		return chain
	}
	return out
}

func foldToolOutput(content string) (string, bool) {
	lines := strings.Split(content, "\n")
	if len(lines) > staleMaskHeadLines+staleMaskTailLines+4 {
		omittedLines := len(lines) - staleMaskHeadLines - staleMaskTailLines
		head := strings.Join(lines[:staleMaskHeadLines], "\n")
		tail := strings.Join(lines[len(lines)-staleMaskTailLines:], "\n")
		if len(head) > staleMaskEdgeMaxChars {
			head = head[:staleMaskEdgeMaxChars] + "..."
		}
		if len(tail) > staleMaskEdgeMaxChars {
			tail = "..." + tail[len(tail)-staleMaskEdgeMaxChars:]
		}
		folded := fmt.Sprintf(
			"%s\n\n[... %d lines (%d chars total) of older tool output masked from active context; re-read if exact middle lines are needed ...]\n\n%s",
			head, omittedLines, len(content), tail,
		)
		if len(folded) < len(content) {
			return folded, true
		}
	}

	// Single-line or dense output fallback (e.g. minified JSON)
	if len(content) > staleMaskEdgeMaxChars*2+256 {
		omittedChars := len(content) - staleMaskEdgeMaxChars*2
		folded := fmt.Sprintf(
			"%s\n\n[... %d chars of older tool output masked from active context; re-read if needed ...]\n\n%s",
			content[:staleMaskEdgeMaxChars],
			omittedChars,
			content[len(content)-staleMaskEdgeMaxChars:],
		)
		return folded, true
	}

	return content, false
}
