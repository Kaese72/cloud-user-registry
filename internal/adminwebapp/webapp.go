// Package adminwebapp holds the endpoints for platform admins: the people who
// operate Humi Cloud itself, as opposed to admins of one Group. See the
// README's "Platform admins".
//
// Every endpoint checks the platformAdmin flag in the database on each call
// rather than trusting anything in the use token, so taking the flag away
// takes effect immediately.
package adminwebapp

import (
	"context"
	"crypto/rsa"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/Kaese72/cloud-user-registry/cloudtoken"
	"github.com/Kaese72/cloud-user-registry/internal/logging"
	"github.com/Kaese72/cloud-user-registry/internal/persistence"
	"github.com/Kaese72/cloud-user-registry/restmodels"
	"github.com/danielgtaylor/huma/v2"
)

type webApp struct {
	persistence persistence.AdminPersistenceDB
	publicKey   *rsa.PublicKey
}

func NewWebApp(p persistence.AdminPersistenceDB, publicKey *rsa.PublicKey) webApp {
	return webApp{persistence: p, publicKey: publicKey}
}

// requirePlatformAdmin verifies the caller's use token and that they are a
// platform admin, returning their user id.
func (app webApp) requirePlatformAdmin(ctx context.Context, authHeader string) (int64, error) {
	userID, _, err := cloudtoken.FromAuthHeader(app.publicKey, authHeader)
	if err != nil {
		return 0, huma.Error401Unauthorized("invalid or expired token")
	}
	platformAdmin, err := app.persistence.IsPlatformAdmin(ctx, userID)
	if err != nil {
		logging.ErrorErr(err, ctx)
		return 0, huma.Error500InternalServerError("failed to check platform admin")
	}
	if !platformAdmin {
		return 0, huma.Error403Forbidden("platform admin required")
	}
	return userID, nil
}

func toAdminUserResponse(u persistence.AdminUser) restmodels.AdminUserResponse {
	groups := make([]restmodels.AdminUserGroupResponse, 0, len(u.Groups))
	for _, g := range u.Groups {
		groups = append(groups, restmodels.AdminUserGroupResponse{
			ID:          g.ID,
			Name:        g.Name,
			Admin:       g.Admin,
			Owner:       g.Owner,
			MemberCount: g.MemberCount,
		})
	}
	return restmodels.AdminUserResponse{
		ID:            u.ID,
		Username:      u.Username,
		Name:          u.Name,
		Surname:       u.Surname,
		Email:         u.Email,
		PlatformAdmin: u.PlatformAdmin,
		CreatedAt:     u.CreatedAt,
		Groups:        groups,
	}
}

// ListUsers returns every user with their Group memberships.
func (app webApp) ListUsers(ctx context.Context, input *struct {
	Authorization string `header:"Authorization"`
}) (*struct {
	Body []restmodels.AdminUserResponse
}, error) {
	if _, err := app.requirePlatformAdmin(ctx, input.Authorization); err != nil {
		return nil, err
	}
	users, err := app.persistence.ListUsersWithGroups(ctx)
	if err != nil {
		logging.ErrorErr(err, ctx)
		return nil, huma.Error500InternalServerError("failed to list users")
	}
	out := make([]restmodels.AdminUserResponse, 0, len(users))
	for _, u := range users {
		out = append(out, toAdminUserResponse(u))
	}
	return &struct {
		Body []restmodels.AdminUserResponse
	}{Body: out}, nil
}

// DeleteUser deletes a user and every Group in which they were the only
// member. It is refused if the user owns a Group with other members, and a
// platform admin can not delete themselves.
//
// Appliances owned by the deleted Groups live in appliance-registry and are
// not touched here; cloud-ui asks the admin to delete them first.
func (app webApp) DeleteUser(ctx context.Context, input *struct {
	Authorization string `header:"Authorization"`
	UserID        int64  `path:"userId"`
}) (*struct {
	Body restmodels.DeleteUserResponse
}, error) {
	callerID, err := app.requirePlatformAdmin(ctx, input.Authorization)
	if err != nil {
		return nil, err
	}
	if input.UserID == callerID {
		return nil, huma.Error400BadRequest("you can not delete yourself")
	}
	deleted, err := app.persistence.DeleteUser(ctx, input.UserID)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, huma.Error404NotFound("user not found")
		}
		var shared persistence.ErrOwnsSharedGroup
		if errors.As(err, &shared) {
			names := make([]string, 0, len(shared.Groups))
			for _, g := range shared.Groups {
				names = append(names, fmt.Sprintf("%q", g.Name))
			}
			return nil, huma.Error409Conflict(fmt.Sprintf("user owns groups with other members: %s", strings.Join(names, ", ")))
		}
		logging.ErrorErr(err, ctx)
		return nil, huma.Error500InternalServerError("failed to delete user")
	}
	return &struct {
		Body restmodels.DeleteUserResponse
	}{Body: restmodels.DeleteUserResponse{DeletedGroupIDs: deleted}}, nil
}
