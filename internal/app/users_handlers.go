package app

import (
	"errors"
	"log/slog"
	"net/http"

	"zoneforge/internal/audit"
	"zoneforge/internal/auth"
	"zoneforge/internal/authlog"
	"zoneforge/internal/federation"
	"zoneforge/internal/i18n"
	"zoneforge/internal/permissions"
	"zoneforge/internal/users"
)

// requirePermission is the general form of the authorisation check. Handlers
// name the capability they need rather than the role that happens to have it.
func (s *Server) requirePermission(permission string, next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		user := UserFrom(r.Context())
		if user == nil {
			unauthorized(w, r)
			return
		}

		// A token brings its permissions with it; a user's are looked up.
		set, ok := r.Context().Value(ctxTokenPermissions).(permissions.Set)
		if !ok {
			var err error
			set, err = s.deps.Users.Permissions(r.Context(), user.ID)
			if err != nil {
				s.internal(w, r, "evaluating permissions", err)
				return
			}
		}
		if !set.Has(permission) {
			writeError(w, r, http.StatusForbidden, "forbidden",
				i18n.TC(r.Context(), "auth.error.permission_missing", i18n.P{"permission": permission}))
			return
		}
		next(w, r)
	})
}

type userView struct {
	ID                        string `json:"id"`
	Username                  string `json:"username"`
	DisplayName               string `json:"display_name"`
	Email                     string `json:"email"`
	SystemAdmin               bool   `json:"system_admin"`
	GlobalZoneAccess          bool   `json:"global_zone_access"`
	EffectiveSystemAdmin      bool   `json:"effective_system_admin"`
	EffectiveGlobalZoneAccess bool   `json:"effective_global_zone_access"`
	TOTPEnabled               bool   `json:"totp_enabled"`
	PasskeyCount              int    `json:"passkey_count"`
	Disabled                  bool   `json:"disabled"`
	LastLoginAt               string `json:"last_login_at"`
	CreatedAt                 string `json:"created_at"`
	// AuthSource: "local" or "sso". An account of the identity provider gets
	// its name, address and provider groups from there.
	AuthSource       string `json:"auth_source"`
	ExternalSyncedAt string `json:"external_synced_at"`
	// AccessLostAt is set for an account of the provider that has no access:
	// gone at the provider (directory) or without a matching assignment
	// (assignment).
	AccessLostAt     string `json:"access_lost_at"`
	AccessLostReason string `json:"access_lost_reason"`
	// RightsManaged says the rights of this account come from assignments
	// only and cannot be given by hand.
	RightsManaged bool `json:"rights_managed"`
}

func toUserView(u *users.User) userView {
	view := userView{
		ID: u.ID, Username: u.Username, DisplayName: u.DisplayName,
		Email: u.Email, SystemAdmin: u.SystemAdmin, GlobalZoneAccess: u.GlobalZoneAccess,
		TOTPEnabled: u.TOTPEnabled, Disabled: !u.Active(), CreatedAt: u.CreatedAt,
		AuthSource: u.AuthSource, ExternalSyncedAt: u.ExternalSyncedAt,
	}
	if u.LastLoginAt.Valid {
		view.LastLoginAt = u.LastLoginAt.String
	}
	return view
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.Users.List(r.Context())
	if err != nil {
		s.internal(w, r, "listing users", err)
		return
	}

	marks, _ := s.deps.Users.AccessMarks(r.Context())
	views := make([]userView, 0, len(list))
	for _, u := range list {
		view := toUserView(u)
		if mark, ok := marks[u.ID]; ok {
			view.AccessLostAt, view.AccessLostReason = mark.AccessLostAt, mark.AccessLostReason
		}
		view.RightsManaged = u.External() && s.manualRightsLocked(r, u.ID)
		if count, countErr := s.deps.Users.PasskeyCount(r.Context(), u.ID); countErr == nil {
			view.PasskeyCount = count
		}
		if scope, scopeErr := s.deps.Users.EffectiveScope(r.Context(), u.ID); scopeErr == nil {
			view.EffectiveSystemAdmin = scope.SystemAdmin
			view.EffectiveGlobalZoneAccess = scope.GlobalZoneAccess
		}
		views = append(views, view)
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": views})
}

type createUserRequest struct {
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
	Password    string `json:"password"`
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req createUserRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	user, err := s.deps.Users.Create(r.Context(), s.deps.DB, users.CreateInput{
		Username: req.Username, DisplayName: req.DisplayName, Email: req.Email,
		Password: req.Password,
	})
	if err != nil {
		switch {
		case errors.Is(err, users.ErrUsernameTaken):
			writeError(w, r, http.StatusConflict, "username_taken", i18n.TC(r.Context(), "api.error.username_taken"))
		case errors.Is(err, users.ErrWeakPassword):
			writeError(w, r, http.StatusUnprocessableEntity, "weak_password",
				i18n.TC(r.Context(), "api.error.weak_password"))
		default:
			writeError(w, r, http.StatusUnprocessableEntity, "invalid_user", err.Error())
		}
		return
	}

	s.audit(r, audit.Event{
		Action: "user.created", ObjectType: "user", ObjectID: user.ID,
		ObjectLabel: user.Username,
		After:       map[string]any{"username": user.Username},
	})
	s.triggerFederationIdentitySync()
	writeJSON(w, http.StatusCreated, map[string]any{"user": toUserView(user)})
}

type updateUserRequest struct {
	Username    *string `json:"username"`
	DisplayName *string `json:"display_name"`
	Email       *string `json:"email"`
	Disabled    *bool   `json:"disabled"`
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	targetID := r.PathValue("id")

	var req updateUserRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	actor := UserFrom(r.Context())

	if req.Username != nil || req.DisplayName != nil || req.Email != nil {
		current, err := s.deps.Users.ByID(r.Context(), targetID)
		if err != nil {
			s.userError(w, r, err)
			return
		}
		// The identity provider overwrites these values at the next sign-in.
		// Accepting a change here would only look as if it had worked.
		if s.externalProfileLocked(r, current) {
			writeError(w, r, http.StatusConflict, "profile_managed",
				i18n.TC(r.Context(), "api.error.profile_managed"))
			return
		}
		username, displayName, email := current.Username, current.DisplayName, current.Email
		if req.Username != nil {
			username = *req.Username
		}
		if req.DisplayName != nil {
			displayName = *req.DisplayName
		}
		if req.Email != nil {
			email = *req.Email
		}
		if err := s.deps.Users.UpdateProfile(r.Context(), targetID, username, displayName, email); err != nil {
			s.userError(w, r, err)
			return
		}
		s.audit(r, audit.Event{
			Action: "user.profile_changed", ObjectType: "user", ObjectID: targetID,
			After: map[string]any{"username": username, "display_name": displayName, "email": email},
		})
	}

	if req.Disabled != nil {
		if actor != nil && actor.ID == targetID && *req.Disabled {
			writeError(w, r, http.StatusForbidden, "self_disable",
				i18n.TC(r.Context(), "api.error.self_disable"))
			return
		}
		if err := s.deps.Users.SetDisabled(r.Context(), targetID, *req.Disabled); err != nil {
			s.userError(w, r, err)
			return
		}
		s.audit(r, audit.Event{
			Action: "user.disabled_changed", ObjectType: "user", ObjectID: targetID,
			After: map[string]any{"disabled": *req.Disabled},
		})
	}

	s.triggerFederationIdentitySync()
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

type adminSetPasswordRequest struct {
	Password string `json:"password"`
}

func (s *Server) handleAdminSetUserPassword(w http.ResponseWriter, r *http.Request) {
	var req adminSetPasswordRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	targetID := r.PathValue("id")
	target, err := s.deps.Users.ByID(r.Context(), targetID)
	if err != nil {
		s.userError(w, r, err)
		return
	}
	// A password nobody may sign in with is not a harmless leftover: it
	// becomes valid the moment the rule changes.
	if !s.localCredentialsAllowed(r, target) {
		writeError(w, r, http.StatusConflict, "local_credentials_disabled",
			i18n.TC(r.Context(), "users.error.no_local_password"))
		return
	}
	if err := s.deps.Users.SetPassword(r.Context(), targetID, req.Password); err != nil {
		s.userError(w, r, err)
		return
	}
	s.audit(r, audit.Event{
		Action: "user.password_reset", ObjectType: "user", ObjectID: targetID,
		Message: "password reset by an administrator; sessions were ended",
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "changed"})
}

func (s *Server) handleAdminResetUserMFA(w http.ResponseWriter, r *http.Request) {
	targetID := r.PathValue("id")
	if err := s.deps.Users.AdminResetMFA(r.Context(), targetID); err != nil {
		s.userError(w, r, err)
		return
	}
	s.audit(r, audit.Event{
		Action: "user.mfa_reset", ObjectType: "user", ObjectID: targetID,
		Message: "TOTP and recovery codes reset by an administrator; passkeys preserved; sessions were ended",
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "reset"})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	targetID := r.PathValue("id")

	if actor := UserFrom(r.Context()); actor != nil && actor.ID == targetID {
		writeError(w, r, http.StatusForbidden, "self_delete",
			i18n.TC(r.Context(), "api.error.self_delete"))
		return
	}

	if err := s.deps.Users.Delete(r.Context(), targetID); err != nil {
		s.userError(w, r, err)
		return
	}

	s.audit(r, audit.Event{
		Action: "user.deleted", ObjectType: "user", ObjectID: targetID,
	})
	s.triggerFederationIdentitySync()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) userError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, users.ErrLastAdmin):
		writeError(w, r, http.StatusConflict, "last_admin",
			i18n.TC(r.Context(), "api.error.last_admin"))
	case errors.Is(err, users.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "user_not_found", i18n.TC(r.Context(), "api.error.user_not_found"))
	case errors.Is(err, users.ErrWeakPassword):
		writeError(w, r, http.StatusUnprocessableEntity, "weak_password", err.Error())
	case errors.Is(err, users.ErrUsernameTaken):
		writeError(w, r, http.StatusConflict, "username_taken", i18n.TC(r.Context(), "api.error.username_taken"))
	default:
		writeError(w, r, http.StatusUnprocessableEntity, "user_update_failed", err.Error())
	}
}

// --- Own account ----------------------------------------------------------

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	user := UserFrom(r.Context())

	set, err := s.deps.Users.Permissions(r.Context(), user.ID)
	if err != nil {
		s.internal(w, r, "evaluating permissions", err)
		return
	}
	remaining, _ := s.deps.Users.RemainingRecoveryCodes(r.Context(), user.ID)

	writeJSON(w, http.StatusOK, map[string]any{
		"user":                     toUserView(user),
		"permissions":              set.List(),
		"recovery_codes_remaining": remaining,
	})
}

// handleAccountLanguage stores the language of the own account. An empty
// code follows the language of the installation.
func (s *Server) handleAccountLanguage(w http.ResponseWriter, r *http.Request) {
	user := UserFrom(r.Context())

	var req struct {
		Language string `json:"language"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	if _, ok := i18n.Parse(req.Language); !ok && req.Language != "" {
		writeError(w, r, http.StatusUnprocessableEntity, "unknown_language",
			i18n.TC(r.Context(), "language.error.unknown", i18n.P{"value": req.Language}))
		return
	}
	if err := s.deps.Users.SetLanguage(r.Context(), user.ID, req.Language); err != nil {
		s.internal(w, r, "saving account language", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"language": req.Language})
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	user := UserFrom(r.Context())

	var req changePasswordRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}
	if !s.localCredentialsAllowed(r, user) {
		writeError(w, r, http.StatusConflict, "local_credentials_disabled",
			i18n.TC(r.Context(), "users.error.password_central"))
		return
	}

	if err := s.deps.Users.ChangePassword(r.Context(), user.ID,
		req.CurrentPassword, req.NewPassword); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "password_change_failed", err.Error())
		return
	}

	// Whoever changes their password because they suspect a foreign sign-in
	// expects it to end. The own session stays.
	if session := SessionFrom(r.Context()); session != nil {
		if err := s.deps.Auth.DestroyOthers(r.Context(), user.ID, session.ID); err != nil {
			s.log.Error("ending other sessions after password change", slog.String("error", err.Error()))
		}
	}

	s.audit(r, audit.Event{
		Action: "user.password_changed", ObjectType: "user", ObjectID: user.ID,
		ObjectLabel: user.Username,
		Message:     "other sessions of this account were ended",
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "changed"})
}

// handleBeginTOTP hands out a secret that is not active yet. It only becomes
// the second factor once a code proves the app has it - a mistyped setup must
// not be able to lock somebody out.
func (s *Server) handleBeginTOTP(w http.ResponseWriter, r *http.Request) {
	user := UserFrom(r.Context())

	secret, uri, err := s.deps.Users.BeginTOTP(r.Context(), user.ID, "Zoneforge", user.Username)
	if errors.Is(err, users.ErrTOTPAlreadyEnabled) {
		writeError(w, r, http.StatusConflict, "totp_already_enabled",
			i18n.TC(r.Context(), "api.error.totp_already_enabled"))
		return
	}
	if err != nil {
		s.internal(w, r, "starting TOTP setup", err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"secret":           secret,
		"provisioning_uri": uri,
		"next_step":        i18n.TC(r.Context(), "mfa.totp.next_step"),
	})
}

type totpConfirmRequest struct {
	Code string `json:"code"`
}

func (s *Server) handleConfirmTOTP(w http.ResponseWriter, r *http.Request) {
	user := UserFrom(r.Context())

	var req totpConfirmRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body", i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	if err := s.deps.Users.ConfirmTOTP(r.Context(), user.ID, req.Code); err != nil {
		if errors.Is(err, users.ErrTOTPInvalid) {
			writeError(w, r, http.StatusUnprocessableEntity, "invalid_code",
				i18n.TC(r.Context(), "api.error.invalid_code"))
			return
		}
		writeError(w, r, http.StatusUnprocessableEntity, "totp_failed", err.Error())
		return
	}

	// Recovery codes come with the factor, not as a separate step someone can
	// skip and then regret.
	codes, err := s.deps.Users.GenerateRecoveryCodes(r.Context(), user.ID, 10)
	if err != nil {
		s.internal(w, r, "generating recovery codes", err)
		return
	}

	s.audit(r, audit.Event{
		Action: "user.totp_enabled", ObjectType: "user", ObjectID: user.ID,
		ObjectLabel: user.Username,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "enabled",
		"recovery_codes": codes,
		"note":           i18n.TC(r.Context(), "mfa.recovery.shown_once"),
	})
}

func (s *Server) handleDisableTOTP(w http.ResponseWriter, r *http.Request) {
	user := UserFrom(r.Context())

	var req totpConfirmRequest
	_ = decodeJSON(w, r, &req)

	// Turning the factor off is a step-up action: knowing the session is not
	// enough, the current code has to be supplied.
	if !s.factorAttemptAllowed(w, r, user.ID) {
		return
	}
	ok, err := s.deps.Users.VerifyTOTP(r.Context(), user.ID, req.Code)
	if err != nil && !errors.Is(err, users.ErrTOTPNotSetup) {
		s.internal(w, r, "verifying TOTP", err)
		return
	}
	if !ok {
		s.deps.Auth.RecordFactorFailure(user.ID)
		s.authLog(r, authlog.MFAFailed, user.Username, "wrong_code")
		writeError(w, r, http.StatusForbidden, "code_required",
			i18n.TC(r.Context(), "mfa.error.code_required_disable"))
		return
	}
	s.deps.Auth.ClearFactorFailures(user.ID)

	if err := s.deps.Users.DisableTOTP(r.Context(), user.ID); err != nil {
		s.internal(w, r, "disabling TOTP", err)
		return
	}

	s.audit(r, audit.Event{
		Action: "user.totp_disabled", ObjectType: "user", ObjectID: user.ID,
		ObjectLabel: user.Username,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "disabled"})
}

func (s *Server) handleRegenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	user := UserFrom(r.Context())

	var req totpConfirmRequest
	_ = decodeJSON(w, r, &req)

	if !s.factorAttemptAllowed(w, r, user.ID) {
		return
	}
	ok, err := s.deps.Users.VerifyTOTP(r.Context(), user.ID, req.Code)
	if err != nil || !ok {
		s.deps.Auth.RecordFactorFailure(user.ID)
		s.authLog(r, authlog.MFAFailed, user.Username, "wrong_code")
		writeError(w, r, http.StatusForbidden, "code_required",
			i18n.TC(r.Context(), "mfa.error.code_required_regenerate"))
		return
	}
	s.deps.Auth.ClearFactorFailures(user.ID)

	codes, err := s.deps.Users.GenerateRecoveryCodes(r.Context(), user.ID, 10)
	if err != nil {
		s.internal(w, r, "generating recovery codes", err)
		return
	}

	s.audit(r, audit.Event{
		Action: "user.recovery_codes_regenerated", ObjectType: "user",
		ObjectID: user.ID, ObjectLabel: user.Username,
		Message: "previous recovery codes were invalidated",
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"recovery_codes": codes,
		"note":           i18n.TC(r.Context(), "mfa.recovery.old_invalid"),
	})
}

// requireZoneAccess enforces per-zone grants on zone-scoped endpoints.
//
// A permission nobody enforces is worse than none - it creates the belief
// that access is controlled.
//
// Administrators always pass: the global role overrides every zone rule,
// otherwise one could lock oneself out.
func (s *Server) requireZoneAccess(needed string, next http.HandlerFunc) http.HandlerFunc {
	tokenPermission := permissions.ZoneRead
	if needed == permissions.AccessWrite {
		tokenPermission = permissions.ZoneWrite
	}
	return s.requireZoneCapability(needed, tokenPermission, next)
}

// requireZoneCapability keeps the human one-level zone model while allowing a
// generic API key to carry a narrower machine scope such as record.write or
// dnssec.manage. Human users still need only their normal zone assignment.
func (s *Server) requireZoneCapability(needed, tokenPermission string, next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		user := UserFrom(r.Context())
		if user == nil {
			unauthorized(w, r)
			return
		}

		zoneID := r.PathValue("id")
		if zoneID == "" {
			next(w, r)
			return
		}

		ref, remote, err := federation.DecodeRemoteRef(zoneID)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "invalid_remote_reference", err.Error())
			return
		}
		if remote {
			if ref.Type != "zone" {
				writeError(w, r, http.StatusBadRequest, "invalid_remote_reference", i18n.TC(r.Context(), "registration.error.not_a_zone"))
				return
			}
			if _, isToken := r.Context().Value(ctxTokenPermissions).(permissions.Set); isToken {
				writeError(w, r, http.StatusForbidden, "api_key_remote_denied",
					i18n.TC(r.Context(), "api.error.api_key_remote_denied"))
				return
			}
			next(w, r)
			return
		}

		if tokenSet, isToken := r.Context().Value(ctxTokenPermissions).(permissions.Set); isToken {
			if !tokenSet.Has(tokenPermission) {
				writeError(w, r, http.StatusForbidden, "zone_access_denied",
					i18n.TC(r.Context(), "auth.error.scope_missing", i18n.P{"permission": tokenPermission}))
				return
			}
			next(w, r)
			return
		}

		access, err := s.deps.Users.ZoneAccess(r.Context(), user.ID, zoneID)
		if err != nil {
			s.internal(w, r, "resolving zone access", err)
			return
		}
		if !accessSufficient(access, needed) {
			writeError(w, r, http.StatusForbidden, "zone_access_denied",
				i18n.TC(r.Context(), "zones.error.access_denied"))
			return
		}
		next(w, r)
	})
}

// requireZoneTopology protects operations that decide on which nodes a zone
// lives and how it gets there: adding or removing a secondary, changing the
// primary, management mode, TSIG.
//
// That is infrastructure, not zone maintenance. A person needs both: access
// to the zone and system administration. Otherwise an account with access to
// a single zone could place it on any node or move its primary. API keys keep
// their explicitly granted scope.
func (s *Server) requireZoneTopology(next http.HandlerFunc) http.HandlerFunc {
	return s.requireZoneAccess(permissions.AccessWrite, func(w http.ResponseWriter, r *http.Request) {
		if APIKeyFrom(r.Context()) == nil {
			user := UserFrom(r.Context())
			if user == nil || !user.SystemAdmin {
				writeError(w, r, http.StatusForbidden, "forbidden",
					i18n.TC(r.Context(), "zones.error.placement_admin_only"))
				return
			}
		}
		next(w, r)
	})
}

// canAccessLocalZone is used when a cross-zone view must be narrowed to the
// zones visible to the current actor. API tokens keep their role-wide read
// semantics; human accounts use their effective direct/group scope.
func (s *Server) canAccessLocalZone(r *http.Request, zoneID string) bool {
	if tokenSet, isToken := r.Context().Value(ctxTokenPermissions).(permissions.Set); isToken {
		return tokenSet.Has(permissions.ZoneRead)
	}
	user := UserFrom(r.Context())
	if user == nil {
		return false
	}
	access, err := s.deps.Users.ZoneAccess(r.Context(), user.ID, zoneID)
	return err == nil && permissions.HasZoneAccess(access)
}

// canManageLocalZone is used only for rendering action affordances. The
// middleware remains authoritative; hiding a button is never a security check.
func (s *Server) canManageLocalZone(r *http.Request, zoneID string) bool {
	if tokenSet, isToken := r.Context().Value(ctxTokenPermissions).(permissions.Set); isToken {
		return tokenSet.Has(permissions.ZoneWrite)
	}
	user := UserFrom(r.Context())
	if user == nil {
		return false
	}
	access, err := s.deps.Users.ZoneAccess(r.Context(), user.ID, zoneID)
	return err == nil && accessSufficient(access, permissions.AccessWrite)
}

// accessSufficient compares the levels. "write" includes "read".
func accessSufficient(has, needed string) bool {
	switch needed {
	case permissions.AccessRead, permissions.AccessWrite:
		return permissions.HasZoneAccess(has)
	}
	return false
}

// factorAttemptAllowed slows down guessing a code within a session. Without
// a limit a six-digit code is tried through in hours.
func (s *Server) factorAttemptAllowed(w http.ResponseWriter, r *http.Request, userID string) bool {
	if s.deps.Auth == nil || s.deps.Auth.FactorAttemptAllowed(userID) {
		return true
	}
	writeError(w, r, http.StatusTooManyRequests, "locked_out",
		i18n.TC(r.Context(), "api.error.locked_out"))
	return false
}

type stepUpRequest struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

// handleStepUp confirms a session again.
//
// Consequential operations require a fresh authentication. An open session on
// an unattended computer must not be enough to delete a zone or download a
// private key.
func (s *Server) handleStepUp(w http.ResponseWriter, r *http.Request) {
	session := SessionFrom(r.Context())
	user := UserFrom(r.Context())
	if session == nil || user == nil {
		unauthorized(w, r)
		return
	}

	var req stepUpRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_body",
			i18n.TC(r.Context(), "api.error.invalid_body"))
		return
	}

	if err := s.deps.Auth.StepUp(r.Context(), session.ID, user.ID, req.Password, req.Code); err != nil {
		switch {
		case errors.Is(err, auth.ErrTOTPRequired):
		case errors.Is(err, auth.ErrLockedOut):
			s.authLog(r, authlog.AuthLocked, user.Username, "step_up_rate_limited")
		default:
			s.authLog(r, authlog.AuthFailed, user.Username, "step_up_rejected")
		}
		switch {
		case errors.Is(err, auth.ErrTOTPRequired):
			writeError(w, r, http.StatusUnauthorized, "totp_required",
				i18n.TC(r.Context(), "auth.error.totp_also_required"))
		case errors.Is(err, auth.ErrLockedOut):
			writeError(w, r, http.StatusTooManyRequests, "locked_out",
				i18n.TC(r.Context(), "api.error.locked_out"))
		default:
			writeError(w, r, http.StatusUnauthorized, "invalid_credentials",
				i18n.TC(r.Context(), "auth.error.not_accepted"))
		}
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"stepped_up_for_minutes": int(auth.StepUpWindow.Minutes()),
	})
}

// requireStepUp protects a consequential operation.
//
// The interface recognises the response by its code and asks; it does not
// need to know which operations are protected.
func (s *Server) requireStepUp(next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		// An integration token cannot confirm again. For machines the token
		// itself is the proof.
		if _, isToken := r.Context().Value(ctxTokenPermissions).(permissions.Set); isToken {
			next(w, r)
			return
		}

		session := SessionFrom(r.Context())
		if session == nil || !session.SteppedUp() {
			writeError(w, r, http.StatusForbidden, "step_up_required",
				i18n.TC(r.Context(), "api.error.step_up_required"))
			return
		}

		next(w, r)
	})
}
