package authara

import (
	"context"

	"github.com/google/uuid"
)

type userIDKeyType struct{}
type rolesKeyType struct{}
type organizationIDKeyType struct{}
type organizationRoleKeyType struct{}
type accountKindKeyType struct{}
type emailVerifiedKeyType struct{}

var (
	accountKindKey      = accountKindKeyType{}
	emailVerifiedKey    = emailVerifiedKeyType{}
	userIDKey           = userIDKeyType{}
	rolesKey            = rolesKeyType{}
	organizationIDKey   = organizationIDKeyType{}
	organizationRoleKey = organizationRoleKeyType{}
)

func withAccessIdentity(ctx context.Context, identity accessIdentity) context.Context {
	ctx = withUserID(ctx, identity.UserID)
	ctx = withRoles(ctx, identity.Roles)
	ctx = withOrganizationID(ctx, identity.OrganizationID)
	ctx = withOrganizationRole(ctx, identity.OrganizationRole)
	ctx = context.WithValue(ctx, emailVerifiedKey, identity.EmailVerified)
	return context.WithValue(ctx, accountKindKey, identity.AccountKind)
}

// withUserID returns a new context containing the authenticated user's ID.
//
// This function is used internally by the SDK to attach authentication
// information to the request context.
func withUserID(ctx context.Context, id uuid.UUID) context.Context {
	return context.WithValue(ctx, userIDKey, id)
}

// UserIDFromContext extracts the authenticated user's ID from the context.
//
// The boolean return value is false if the request is unauthenticated or
// if no user ID has been attached to the context.
func UserIDFromContext(ctx context.Context) (uuid.UUID, bool) {
	id, ok := ctx.Value(userIDKey).(uuid.UUID)
	return id, ok
}

// IsAuthenticated reports whether the context contains authentication
// information for a user.
func IsAuthenticated(ctx context.Context) bool {
	_, ok := UserIDFromContext(ctx)
	return ok
}

// withRoles returns a new context containing the authenticated user's roles.
//
// This function is used internally by the SDK to attach role information
// to the request context.
func withRoles(ctx context.Context, roles []string) context.Context {
	return context.WithValue(ctx, rolesKey, roles)
}

// RolesFromContext extracts the authenticated user's roles from the context.
//
// The boolean return value is false if no roles have been attached to the
// context or if the request is unauthenticated.
func RolesFromContext(ctx context.Context) ([]string, bool) {
	roles, ok := ctx.Value(rolesKey).([]string)
	return roles, ok
}

func withOrganizationID(ctx context.Context, id uuid.UUID) context.Context {
	return context.WithValue(ctx, organizationIDKey, id)
}

// OrganizationIDFromContext extracts the active organization ID from the context.
func OrganizationIDFromContext(ctx context.Context) (uuid.UUID, bool) {
	id, ok := ctx.Value(organizationIDKey).(uuid.UUID)
	return id, ok && id != uuid.Nil
}

func withOrganizationRole(ctx context.Context, role string) context.Context {
	return context.WithValue(ctx, organizationRoleKey, role)
}

// OrganizationRoleFromContext extracts the user's role in the active organization.
func OrganizationRoleFromContext(ctx context.Context) (string, bool) {
	role, ok := ctx.Value(organizationRoleKey).(string)
	return role, ok && role != ""
}

// AccountKindFromContext returns the account kind from the verified access
// credential. Older signed access tokens have standard account semantics.
func AccountKindFromContext(ctx context.Context) (string, bool) {
	kind, ok := ctx.Value(accountKindKey).(string)
	return kind, ok && kind != ""
}

// EmailVerifiedFromContext returns the signed mailbox verification claim. The
// second value is false when verified authentication is absent from the context.
func EmailVerifiedFromContext(ctx context.Context) (bool, bool) {
	verified, ok := ctx.Value(emailVerifiedKey).(bool)
	return verified, ok
}
