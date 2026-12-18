package auth

import (
	"context"
	"errors"
	"time"

	"github.com/neurorune/kaneo/internal/dbx"
	"github.com/neurorune/kaneo/internal/httpx"
)

type Store struct {
	Pool *dbx.Pool
}

func NewStore(pool *dbx.Pool) *Store { return &Store{Pool: pool} }

func NewID() string { return httpx.NewID() }

const userCols = `id, name, email, email_verified, image, created_at, updated_at, is_anonymous, locale, role, banned, ban_reason, ban_expires`

type rowScanner interface{ Scan(dest ...any) error }

func scanUser(row rowScanner) (*User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Name, &u.Email, &u.EmailVerified, &u.Image, &u.CreatedAt,
		&u.UpdatedAt, &u.IsAnonymous, &u.Locale, &u.Role, &u.Banned, &u.BanReason, &u.BanExpires)
	if errors.Is(err, dbx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Store) FindUserByEmail(ctx context.Context, email string) (*User, error) {
	return scanUser(s.Pool.QueryRow(ctx, `select `+userCols+` from "user" where lower(email)=lower($1) limit 1`, email))
}

func (s *Store) FindUserByID(ctx context.Context, id string) (*User, error) {
	return scanUser(s.Pool.QueryRow(ctx, `select `+userCols+` from "user" where id=$1`, id))
}

func (s *Store) CreateUser(ctx context.Context, u *User, password string) error {
	now := time.Now().UTC()
	u.CreatedAt, u.UpdatedAt = now, now
	role := "user"
	if u.Role != nil && *u.Role != "" {
		role = *u.Role
	}
	u.Role = &role
	if u.IsAnonymous == nil {
		v := false
		u.IsAnonymous = &v
	}
	banned := false
	u.Banned = &banned
	err := s.Pool.QueryRow(ctx, `insert into "user"
		(id, name, email, email_verified, image, created_at, updated_at, is_anonymous, locale, role, email_verification_required)
		values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,false) returning id`,
		u.ID, u.Name, u.Email, u.EmailVerified, u.Image, u.CreatedAt, u.UpdatedAt, *u.IsAnonymous, u.Locale, *u.Role).Scan(&u.ID)
	if err != nil {
		return err
	}
	if password != "" {
		hash, err := HashPassword(password)
		if err != nil {
			return err
		}
		if _, err := s.Pool.Exec(ctx, `insert into account (id, account_id, provider_id, user_id, password, created_at, updated_at)
			values($1,$2,'credential',$3,$4,$5,$5)`, NewID(), u.ID, u.ID, hash, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) UpdateUserNameEmail(ctx context.Context, id, name, email string) error {
	_, err := s.Pool.Exec(ctx, `update "user" set name=$2, email=$3, updated_at=now() where id=$1`, id, name, email)
	return err
}

func (s *Store) UpdateUserLocale(ctx context.Context, id, locale string) error {
	_, err := s.Pool.Exec(ctx, `update "user" set locale=$2, updated_at=now() where id=$1`, id, locale)
	return err
}

func (s *Store) CreateSession(ctx context.Context, sess *Session, ip, ua string) error {
	now := time.Now().UTC()
	sess.ID = NewID()
	sess.Token = RandomToken(32)
	sess.CreatedAt, sess.UpdatedAt = now, now
	sess.ExpiresAt = now.Add(SessionLifetime)
	sess.IPAddress = &ip
	sess.UserAgent = &ua
	_, err := s.Pool.Exec(ctx, `insert into session
		(id, user_id, expires_at, token, created_at, updated_at, ip_address, user_agent, active_organization_id)
		values($1,$2,$3,$4,$5,$5,$6,$7,$8)`,
		sess.ID, sess.UserID, sess.ExpiresAt, sess.Token, sess.CreatedAt, sess.IPAddress, sess.UserAgent, sess.ActiveOrganizationID)
	return err
}

const sessionCols = `id, user_id, expires_at, token, created_at, updated_at, ip_address, user_agent, active_organization_id, active_team_id, impersonated_by`

func scanSession(row rowScanner) (*Session, error) {
	var s Session
	err := row.Scan(&s.ID, &s.UserID, &s.ExpiresAt, &s.Token, &s.CreatedAt, &s.UpdatedAt,
		&s.IPAddress, &s.UserAgent, &s.ActiveOrganizationID, &s.ActiveTeamID, &s.ImpersonatedBy)
	if errors.Is(err, dbx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	s.Token = ""
	return &s, nil
}

func (s *Store) GetSession(ctx context.Context, token string) (*Session, *User, error) {
	sess, err := scanSession(s.Pool.QueryRow(ctx, `select `+sessionCols+` from session where token=$1`, token))
	if err != nil {
		return nil, nil, err
	}
	if !sess.ExpiresAt.After(time.Now()) {
		_ = s.DeleteSession(ctx, sess.ID)
		return nil, nil, ErrNotFound
	}
	u, err := s.FindUserByID(ctx, sess.UserID)
	if err != nil {
		return nil, nil, err
	}
	return sess, u, nil
}

func (s *Store) TouchSession(ctx context.Context, id string) error {
	_, err := s.Pool.Exec(ctx, `update session set updated_at=now() where id=$1`, id)
	return err
}

// RefreshSession extends a session's expiry and records the activity, matching
// better-auth's sliding session refresh. It refuses to revive an expired
// session.
func (s *Store) RefreshSession(ctx context.Context, id string, expiresAt time.Time) error {
	now := time.Now().UTC()
	tag, err := s.Pool.Exec(ctx, `update session set expires_at=$2, updated_at=$3 where id=$1 and expires_at > $3`,
		id, expiresAt, now)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteSession(ctx context.Context, id string) error {
	_, err := s.Pool.Exec(ctx, `delete from session where id=$1`, id)
	return err
}

func (s *Store) DeleteUserSessions(ctx context.Context, userID string) error {
	_, err := s.Pool.Exec(ctx, `delete from session where user_id=$1`, userID)
	return err
}

func (s *Store) ListUserSessions(ctx context.Context, userID string) ([]Session, error) {
	rows, err := s.Pool.Query(ctx, `select `+sessionCols+` from session where user_id=$1 and expires_at > now() order by created_at desc`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		s, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *s)
	}
	return out, rows.Err()
}

func (s *Store) SetActiveOrganization(ctx context.Context, sessionID, orgID string) error {
	_, err := s.Pool.Exec(ctx, `update session set active_organization_id=$2, updated_at=now() where id=$1`, sessionID, orgID)
	return err
}

func (s *Store) UpdatePassword(ctx context.Context, userID, hash string) error {
	tag, err := s.Pool.Exec(ctx, `update account set password=$2, updated_at=now() where user_id=$1 and provider_id='credential'`, userID, hash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		_, err = s.Pool.Exec(ctx, `insert into account (id, account_id, provider_id, user_id, password, created_at, updated_at)
			values($1,$2,'credential',$2,$3,now(),now())`, NewID(), userID, hash)
	}
	return err
}

func (s *Store) GetPasswordHash(ctx context.Context, userID string) (string, error) {
	var hash *string
	err := s.Pool.QueryRow(ctx, `select password from account where user_id=$1 and provider_id='credential' limit 1`, userID).Scan(&hash)
	if errors.Is(err, dbx.ErrNoRows) || hash == nil {
		return "", ErrNotFound
	}
	return *hash, err
}

func (s *Store) SetEmailVerified(ctx context.Context, userID string, v bool) error {
	_, err := s.Pool.Exec(ctx, `update "user" set email_verified=$2, updated_at=now() where id=$1`, userID, v)
	return err
}
