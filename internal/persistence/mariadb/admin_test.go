package mariadb

import (
	"database/sql"
	"reflect"
	"testing"

	"github.com/Kaese72/cloud-user-registry/internal/persistence"
)

func TestDecodeAdminUserGroups(t *testing.T) {
	got, err := decodeAdminUserGroups(sql.NullString{})
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("NULL: got %v, %v; want empty list", got, err)
	}

	// MariaDB writes BOOLEAN columns as 0/1; accept true/false too.
	got, err = decodeAdminUserGroups(sql.NullString{Valid: true, String: `[
		{"id": 2, "name": "Home", "admin": 1, "owner": 0, "memberCount": 3},
		{"id": 5, "name": "Solo", "admin": true, "owner": true, "memberCount": 1}]`})
	if err != nil {
		t.Fatal(err)
	}
	want := []persistence.AdminUserGroup{
		{Group: persistence.Group{ID: 2, Name: "Home"}, Membership: persistence.Membership{Admin: true}, MemberCount: 3},
		{Group: persistence.Group{ID: 5, Name: "Solo"}, Membership: persistence.Membership{Admin: true, Owner: true}, MemberCount: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	if _, err := decodeAdminUserGroups(sql.NullString{Valid: true, String: `[{"admin": "yes"}]`}); err == nil {
		t.Fatal("want error for a non-boolean admin value")
	}
}
