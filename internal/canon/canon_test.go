package canon

import "testing"

func TestNormalizeEndpointPath(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "αριθμητικό ID και αντεστραμμένα query keys",
			in:   "http://api.corp.local:8080/api/v1/users/102/?sort=asc&active=1",
			want: "/api/v1/users/{int}?active&sort",
		},
		{
			name: "ίδιο endpoint με διαφορετικό αριθμητικό ID",
			in:   "http://api.corp.local:8080/api/v1/users/101?active=1&sort=asc",
			want: "/api/v1/users/{int}?active&sort",
		},
		{
			name: "σύμπτυξη UUID segment χωρίς αλλοίωση v2 prefix",
			in:   "/api/v2/orders/550e8400-e29b-41d4-a716-446655440000/invoice",
			want: "/api/v2/orders/{uuid}/invoice",
		},
		{
			name: "σύμπτυξη 24-char hex ObjectID",
			in:   "/items/507f1f77bcf86cd799439011",
			want: "/items/{hex}",
		},
		{
			name: "root path",
			in:   "https://app.corp.local",
			want: "/",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := NormalizeEndpointPath(tc.in)
			if got != tc.want {
				t.Fatalf("NormalizeEndpointPath(%q) = %q, αναμενόταν %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestHostVsVHostHelpers(t *testing.T) {
	if !IsIPAddress("10.10.10.5") {
		t.Fatal("αναμενόταν true για έγκυρη IPv4")
	}
	if IsIPAddress("api.corp.local") {
		t.Fatal("αναμενόταν false για FQDN")
	}
	if got := VHostKey("API.Corp.Local.:8443"); got != "vhost:api.corp.local" {
		t.Fatalf("VHostKey = %q, αναμενόταν vhost:api.corp.local", got)
	}
}
