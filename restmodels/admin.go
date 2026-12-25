package restmodels

import "time"

// AdminUserGroupResponse is one Group membership of a user, as a platform
// admin sees it. MemberCount is the Group's total number of members: a Group
// with MemberCount 1 is deleted along with the user.
type AdminUserGroupResponse struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Admin       bool   `json:"admin"`
	Owner       bool   `json:"owner"`
	MemberCount int    `json:"memberCount"`
}

// AdminUserResponse is a user as a platform admin sees it.
type AdminUserResponse struct {
	ID            int64                    `json:"id"`
	Username      string                   `json:"username"`
	Name          string                   `json:"name"`
	Surname       string                   `json:"surname"`
	Email         string                   `json:"email"`
	PlatformAdmin bool                     `json:"platformAdmin"`
	CreatedAt     time.Time                `json:"createdAt"`
	Groups        []AdminUserGroupResponse `json:"groups"`
}

// DeleteUserResponse lists the Groups deleted along with the user: those in
// which they were the only member.
type DeleteUserResponse struct {
	DeletedGroupIDs []int64 `json:"deletedGroupIds"`
}

// PlatformAdminResponse answers "is this user a platform admin" for internal
// service callers (see internalwebapp).
type PlatformAdminResponse struct {
	PlatformAdmin bool `json:"platformAdmin"`
}
