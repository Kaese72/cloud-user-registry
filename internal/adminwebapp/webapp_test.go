package adminwebapp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/Kaese72/cloud-user-registry/cloudtoken"
	"github.com/Kaese72/cloud-user-registry/internal/persistence"
	"github.com/danielgtaylor/huma/v2"
)

type fakeDB struct {
	admins    map[int64]bool
	users     []persistence.AdminUser
	deleteErr error
	deleted   []int64
}

func (d *fakeDB) IsPlatformAdmin(_ context.Context, userID int64) (bool, error) {
	return d.admins[userID], nil
}

func (d *fakeDB) ListUsersWithGroups(_ context.Context) ([]persistence.AdminUser, error) {
	return d.users, nil
}

func (d *fakeDB) DeleteUser(_ context.Context, userID int64) ([]int64, error) {
	if d.deleteErr != nil {
		return nil, d.deleteErr
	}
	d.deleted = append(d.deleted, userID)
	return []int64{100}, nil
}

const adminID, otherID = 1, 2

func setup(t *testing.T) (webApp, *fakeDB, func(userID int64) string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	db := &fakeDB{admins: map[int64]bool{adminID: true}}
	bearer := func(userID int64) string {
		token, err := cloudtoken.Sign(key, userID, 10, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return "Bearer " + token
	}
	return NewWebApp(db, &key.PublicKey), db, bearer
}

func statusOf(err error) int {
	var se huma.StatusError
	if errors.As(err, &se) {
		return se.GetStatus()
	}
	return 0
}

type listInput = struct {
	Authorization string `header:"Authorization"`
}

type deleteInput = struct {
	Authorization string `header:"Authorization"`
	UserID        int64  `path:"userId"`
}

func TestListUsersRequiresPlatformAdmin(t *testing.T) {
	app, _, bearer := setup(t)
	for name, tc := range map[string]struct {
		header string
		want   int
	}{
		"no token":       {header: "", want: http.StatusUnauthorized},
		"not an admin":   {header: bearer(otherID), want: http.StatusForbidden},
		"platform admin": {header: bearer(adminID), want: 0},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := app.ListUsers(context.Background(), &listInput{Authorization: tc.header})
			if statusOf(err) != tc.want {
				t.Fatalf("got %v, want status %d", err, tc.want)
			}
		})
	}
}

func TestDeleteUserRequiresPlatformAdmin(t *testing.T) {
	app, db, bearer := setup(t)
	_, err := app.DeleteUser(context.Background(), &deleteInput{Authorization: bearer(otherID), UserID: 3})
	if statusOf(err) != http.StatusForbidden {
		t.Fatalf("got %v, want 403", err)
	}
	if len(db.deleted) != 0 {
		t.Fatal("deleted a user without platform admin")
	}
}

func TestDeleteUserRefusesSelf(t *testing.T) {
	app, db, bearer := setup(t)
	_, err := app.DeleteUser(context.Background(), &deleteInput{Authorization: bearer(adminID), UserID: adminID})
	if statusOf(err) != http.StatusBadRequest {
		t.Fatalf("got %v, want 400", err)
	}
	if len(db.deleted) != 0 {
		t.Fatal("deleted the caller")
	}
}

func TestDeleteUser(t *testing.T) {
	app, db, bearer := setup(t)
	out, err := app.DeleteUser(context.Background(), &deleteInput{Authorization: bearer(adminID), UserID: otherID})
	if err != nil {
		t.Fatal(err)
	}
	if len(db.deleted) != 1 || db.deleted[0] != otherID {
		t.Fatalf("deleted %v, want [%d]", db.deleted, otherID)
	}
	if len(out.Body.DeletedGroupIDs) != 1 || out.Body.DeletedGroupIDs[0] != 100 {
		t.Fatalf("got deleted groups %v", out.Body.DeletedGroupIDs)
	}
}

func TestDeleteUserErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want int
	}{
		"missing user":       {err: sql.ErrNoRows, want: http.StatusNotFound},
		"owns shared group":  {err: persistence.ErrOwnsSharedGroup{Groups: []persistence.Group{{ID: 5, Name: "Home"}}}, want: http.StatusConflict},
		"database exploding": {err: errors.New("boom"), want: http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			app, db, bearer := setup(t)
			db.deleteErr = tc.err
			_, err := app.DeleteUser(context.Background(), &deleteInput{Authorization: bearer(adminID), UserID: otherID})
			if statusOf(err) != tc.want {
				t.Fatalf("got %v, want status %d", err, tc.want)
			}
		})
	}
}
