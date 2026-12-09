package export

import "testing"

func TestUUID5(t *testing.T) {
	// RFC 4122 name-based UUID: uuid5(NAMESPACE_DNS, "python.org").
	dns := parseUUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
	if got := uuid5(dns, "python.org"); got != "886313e1-3b8a-5372-9b90-0c9aee199e5d" {
		t.Fatal(got)
	}
	if u := uuid4(); len(u) != 36 || u[14] != '4' {
		t.Fatal(u)
	}
}
