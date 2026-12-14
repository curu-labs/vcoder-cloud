package main

import (
	"strings"
	"testing"
)

func TestCheckSecretsFailsClosed(t *testing.T) {
	a := strings.Repeat("a", 32)
	b := strings.Repeat("b", 32)
	c := strings.Repeat("c", 32)
	d := strings.Repeat("d", 32)

	for name, tc := range map[string]struct {
		jwt, master, internal, service string
		multiPod, ok                   bool
	}{
		"single pod valid":              {a, b, "", "", false, true},
		"single pod with service token": {a, b, "", d, false, true},
		"multi pod all distinct":        {a, b, c, d, true, true},
		"missing jwt":                   {"", b, "", "", false, false},
		"short jwt":                     {"short-jwt", b, "", "", false, false},
		"missing master":                {a, "", "", "", false, false},
		"short master":                  {a, "short-master", "", "", false, false},
		"master equals jwt":             {a, a, "", "", false, false},
		"multi pod missing internal":    {a, b, "", "", true, false},
		"multi pod short internal":      {a, b, "short", "", true, false},
		"internal equals jwt":           {a, b, a, "", true, false},
		"internal equals master":        {a, b, b, "", true, false},
		"short service token":           {a, b, "", "short-svc", false, false},
		"service equals jwt":            {a, b, "", a, false, false},
		"service equals master":         {a, b, "", b, false, false},
		"service equals internal":       {a, b, c, c, true, false},
	} {
		if err := checkSecrets(tc.jwt, tc.master, tc.internal, tc.service, tc.multiPod); (err == nil) != tc.ok {
			t.Errorf("%s: checkSecrets err = %v, want ok=%v", name, err, tc.ok)
		}
	}
}
