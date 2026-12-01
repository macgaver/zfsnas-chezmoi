package system

import (
	"reflect"
	"testing"
)

func argv(s string) []string {
	var out []string
	for _, t := range splitRawQEMU(s) {
		out = append(out, t.Value)
	}
	return out
}

// Spaces in SMBIOS strings must survive: Incus splits raw.qemu with
// shellquote, so the clause is single-quoted instead of mangled to "_".
func TestSMBIOSType4KeepsSpaces(t *testing.T) {
	s := &LXDSMBIOSType4{
		Manufacturer:    "Advanced Micro Devices, Inc.",
		Version:         "AMD Ryzen 7 3700X 8-Core Processor",
		SockPfx:         "AM4",
		ProcessorFamily: 107,
		MaxSpeed:        4400,
		CurrentSpeed:    3600,
	}
	raw := updateRawQEMUSMBIOSType4("-global foo=bar", s)
	want := []string{"-global", "foo=bar", "-smbios",
		"type=4,sock_pfx=AM4,manufacturer=Advanced Micro Devices,, Inc.,version=AMD Ryzen 7 3700X 8-Core Processor,processor-family=107,max-speed=4400,current-speed=3600"}
	if got := argv(raw); !reflect.DeepEqual(got, want) {
		t.Fatalf("argv mismatch\nraw:  %s\ngot:  %q\nwant: %q", raw, got, want)
	}
	back := parseRawQEMUSMBIOSType4(raw)
	if back == nil || *back != *s {
		t.Fatalf("round-trip mismatch: %+v", back)
	}
	// Re-saving replaces, never duplicates, and keeps unrelated args.
	s.Version = "It's a \"CPU\""
	raw2 := updateRawQEMUSMBIOSType4(raw, s)
	if n := len(argv(raw2)); n != 4 {
		t.Fatalf("expected 4 argv elements after re-save, got %d: %s", n, raw2)
	}
	if back := parseRawQEMUSMBIOSType4(raw2); back == nil || back.Version != s.Version {
		t.Fatalf("quote round-trip failed: %s -> %+v", raw2, back)
	}
}

func TestStripSMBIOSKeepsOtherQuotedArgs(t *testing.T) {
	raw := `-smbios 'type=1,product=My Box' -set "device.x.prop=a  b" -smbios 'type=4,version=AMD Ryzen 7'`
	got := stripExistingSMBIOSClause(raw, "type=4")
	want := `-smbios 'type=1,product=My Box' -set "device.x.prop=a  b"`
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if p := parseRawQEMUSMBIOSType1(got); p == nil || p.Product != "My Box" {
		t.Fatalf("type1 parse: %+v", p)
	}
}

func TestSplitRawQEMUShellRules(t *testing.T) {
	cases := map[string][]string{
		`a  b`:               {"a", "b"},
		`'x y'z`:             {"x yz"},
		`"a \"b\" \\c"`:      {`a "b" \c`},
		`a\ b`:               {"a b"},
		`'it'\''s'`:          {"it's"},
		`-smbios type=1,a=b`: {"-smbios", "type=1,a=b"},
	}
	for in, want := range cases {
		if got := argv(in); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %q want %q", in, got, want)
		}
	}
}
