package mariadb

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Kaese72/cloud-user-registry/internal/persistence"
)

func (m mariadbPersistence) IsPlatformAdmin(ctx context.Context, userID int64) (bool, error) {
	var platformAdmin bool
	row := m.db.QueryRowContext(ctx, `SELECT platformAdmin FROM users WHERE id = ?`, userID)
	if err := row.Scan(&platformAdmin); err != nil {
		if err == sql.ErrNoRows {
			return false, nil
		}
		return false, err
	}
	return platformAdmin, nil
}

// ListUsersWithGroups returns every user with their groups in one statement.
// Each user is one row and their groups come back as a JSON array from a
// correlated subquery, so a WHERE or LIMIT on the outer query applies to
// users, not to memberships.
func (m mariadbPersistence) ListUsersWithGroups(ctx context.Context) ([]persistence.AdminUser, error) {
	rows, err := m.db.QueryContext(ctx, `
		SELECT users.id, users.username, users.name, users.surname, users.email,
			users.platformAdmin, users.createdAt,
			(SELECT JSON_ARRAYAGG(JSON_OBJECT(
					'id', groups.id,
					'name', groups.name,
					'admin', groupUsers.admin,
					'owner', groupUsers.owner,
					'memberCount', (SELECT COUNT(*) FROM groupUsers AS members WHERE members.groupId = groups.id)
				) ORDER BY groups.name ASC)
			FROM groupUsers
			INNER JOIN groups ON groups.id = groupUsers.groupId
			WHERE groupUsers.userId = users.id) AS groupsJSON
		FROM users
		ORDER BY users.username ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := []persistence.AdminUser{}
	for rows.Next() {
		var u persistence.AdminUser
		var groupsJSON sql.NullString
		if err := rows.Scan(&u.ID, &u.Username, &u.Name, &u.Surname, &u.Email, &u.PlatformAdmin, &u.CreatedAt, &groupsJSON); err != nil {
			return nil, err
		}
		groups, err := decodeAdminUserGroups(groupsJSON)
		if err != nil {
			return nil, fmt.Errorf("decoding groups of user %d: %w", u.ID, err)
		}
		u.Groups = groups
		users = append(users, u)
	}
	return users, rows.Err()
}

// adminUserGroupRow is one element of the groupsJSON array.
type adminUserGroupRow struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Admin       jsonBool `json:"admin"`
	Owner       jsonBool `json:"owner"`
	MemberCount int      `json:"memberCount"`
}

// decodeAdminUserGroups parses the groupsJSON column. JSON_ARRAYAGG over no
// rows gives NULL, which becomes an empty list.
func decodeAdminUserGroups(groupsJSON sql.NullString) ([]persistence.AdminUserGroup, error) {
	groups := []persistence.AdminUserGroup{}
	if !groupsJSON.Valid {
		return groups, nil
	}
	var parsed []adminUserGroupRow
	if err := json.Unmarshal([]byte(groupsJSON.String), &parsed); err != nil {
		return nil, err
	}
	for _, g := range parsed {
		groups = append(groups, persistence.AdminUserGroup{
			Group:       persistence.Group{ID: g.ID, Name: g.Name},
			Membership:  persistence.Membership{Admin: bool(g.Admin), Owner: bool(g.Owner)},
			MemberCount: g.MemberCount,
		})
	}
	return groups, nil
}

// jsonBool accepts true/false as well as 0/1. MariaDB's BOOLEAN is
// TINYINT(1), so JSON_OBJECT puts it in the JSON as a number.
type jsonBool bool

func (b *jsonBool) UnmarshalJSON(data []byte) error {
	switch string(data) {
	case "true", "1":
		*b = true
	case "false", "0", "null":
		*b = false
	default:
		return fmt.Errorf("invalid boolean %s", data)
	}
	return nil
}

func (m mariadbPersistence) DeleteUser(ctx context.Context, userID int64) ([]int64, error) {
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var id int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM users WHERE id = ? FOR UPDATE`, userID).Scan(&id); err != nil {
		return nil, err
	}

	rows, err := tx.QueryContext(ctx, `
		SELECT groups.id, groups.name, groupUsers.owner,
			(SELECT COUNT(*) FROM groupUsers AS members WHERE members.groupId = groups.id)
		FROM groupUsers
		INNER JOIN groups ON groups.id = groupUsers.groupId
		WHERE groupUsers.userId = ?
		FOR UPDATE`, userID)
	if err != nil {
		return nil, err
	}
	soloGroupIDs := []int64{}
	var sharedOwned []persistence.Group
	for rows.Next() {
		var g persistence.Group
		var owner bool
		var memberCount int
		if err := rows.Scan(&g.ID, &g.Name, &owner, &memberCount); err != nil {
			rows.Close()
			return nil, err
		}
		switch {
		case memberCount <= 1:
			soloGroupIDs = append(soloGroupIDs, g.ID)
		case owner:
			sharedOwned = append(sharedOwned, g)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if len(sharedOwned) > 0 {
		return nil, persistence.ErrOwnsSharedGroup{Groups: sharedOwned}
	}

	// Memberships, invitations (to and from the user) and password resets go
	// with the user through ON DELETE CASCADE.
	if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, userID); err != nil {
		return nil, err
	}
	if len(soloGroupIDs) > 0 {
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(soloGroupIDs)), ",")
		args := make([]interface{}, len(soloGroupIDs))
		for i, gid := range soloGroupIDs {
			args[i] = gid
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM groups WHERE id IN (`+placeholders+`)`, args...); err != nil {
			return nil, err
		}
	}
	return soloGroupIDs, tx.Commit()
}
