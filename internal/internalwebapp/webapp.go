// Package internalwebapp holds endpoints meant for other cloud services. The
// handlers don't authenticate the caller: they must only be registered on the
// internal listener, whose router requires an allow-listed Kubernetes
// ServiceAccount (huemie-lib/k8sauth, see main.go).
package internalwebapp

import (
	"context"
	"database/sql"

	"github.com/Kaese72/cloud-user-registry/internal/logging"
	"github.com/Kaese72/cloud-user-registry/internal/persistence"
	"github.com/Kaese72/cloud-user-registry/restmodels"
	"github.com/danielgtaylor/huma/v2"
)

type persistenceDB interface {
	GetUserByID(ctx context.Context, id int64) (persistence.User, error)
	GetMembership(ctx context.Context, groupID int64, userID int64) (persistence.Membership, error)
	IsPlatformAdmin(ctx context.Context, userID int64) (bool, error)
}

type webApp struct {
	persistence persistenceDB
}

func NewWebApp(p persistenceDB) webApp {
	return webApp{persistence: p}
}

// GetGroupMember reports whether userId is currently a member of groupId,
// returning the user's profile when they are. Callers use it both to
// establish a cloud user's identity at login and to re-check that access has
// not been revoked since.
func (app webApp) GetGroupMember(ctx context.Context, input *struct {
	GroupID int64 `path:"groupId"`
	UserID  int64 `path:"userId"`
}) (*struct {
	Body restmodels.MemberAccessResponse
}, error) {
	if _, err := app.persistence.GetMembership(ctx, input.GroupID, input.UserID); err != nil {
		if err == sql.ErrNoRows {
			return &struct {
				Body restmodels.MemberAccessResponse
			}{Body: restmodels.MemberAccessResponse{IsMember: false}}, nil
		}
		logging.ErrorErr(err, ctx)
		return nil, huma.Error500InternalServerError("failed to verify group membership")
	}
	user, err := app.persistence.GetUserByID(ctx, input.UserID)
	if err != nil {
		logging.ErrorErr(err, ctx)
		return nil, huma.Error500InternalServerError("failed to get user")
	}
	return &struct {
		Body restmodels.MemberAccessResponse
	}{Body: restmodels.MemberAccessResponse{
		IsMember: true,
		User: &restmodels.UserResponse{
			ID: user.ID, Username: user.Username, Name: user.Name, Surname: user.Surname, Email: user.Email,
		},
	}}, nil
}

// GetPlatformAdmin reports whether userId is a platform admin (see the
// README's "Platform admins"). Other services, such as appliance-registry,
// use it to authorize their own admin endpoints. A user that does not exist
// is reported as not being one.
func (app webApp) GetPlatformAdmin(ctx context.Context, input *struct {
	UserID int64 `path:"userId"`
}) (*struct {
	Body restmodels.PlatformAdminResponse
}, error) {
	platformAdmin, err := app.persistence.IsPlatformAdmin(ctx, input.UserID)
	if err != nil {
		logging.ErrorErr(err, ctx)
		return nil, huma.Error500InternalServerError("failed to check platform admin")
	}
	return &struct {
		Body restmodels.PlatformAdminResponse
	}{Body: restmodels.PlatformAdminResponse{PlatformAdmin: platformAdmin}}, nil
}
