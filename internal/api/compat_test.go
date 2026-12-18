package api

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestDescriptionPageIsRuneSafe(t *testing.T) {
	content := strings.Repeat("é", descriptionChunkRunes+10)
	page, ok := descriptionPage(content, 0, "")
	if !ok {
		t.Fatal("first page was rejected")
	}
	first, _ := page["content"].(string)
	if !utf8.ValidString(first) {
		t.Fatal("first page split a multi-byte character")
	}
	if got := utf8.RuneCountInString(first); got != descriptionChunkRunes {
		t.Fatalf("first page has %d runes, want %d", got, descriptionChunkRunes)
	}
	version, _ := page["version"].(string)
	if next, _ := page["nextOffset"].(int); next != descriptionChunkRunes {
		t.Fatalf("nextOffset = %#v, want %d", page["nextOffset"], descriptionChunkRunes)
	}

	second, ok := descriptionPage(content, descriptionChunkRunes, version)
	if !ok {
		t.Fatal("second page was rejected with the current version")
	}
	rest, _ := second["content"].(string)
	if !utf8.ValidString(rest) || utf8.RuneCountInString(rest) != 10 {
		t.Fatalf("second page = %q", rest)
	}
	if second["nextOffset"] != nil {
		t.Fatalf("second page nextOffset = %#v, want nil", second["nextOffset"])
	}
}

func TestDescriptionPageVersionConflict(t *testing.T) {
	page, ok := descriptionPage("original", 0, "")
	if !ok {
		t.Fatal("first page was rejected")
	}
	version, _ := page["version"].(string)
	if _, ok := descriptionPage("changed", 0, version); ok {
		t.Fatal("stale version was accepted")
	}
	if _, ok := descriptionPage("original", 0, version); !ok {
		t.Fatal("current version was rejected")
	}
}

func TestDescriptionPageOffsetClamping(t *testing.T) {
	page, ok := descriptionPage("short", 100, "")
	if !ok {
		t.Fatal("page was rejected")
	}
	if page["content"] != "" || page["nextOffset"] != nil {
		t.Fatalf("offset past the end = %#v", page)
	}
}
