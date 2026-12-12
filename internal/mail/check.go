package mail

import (
	"context"
	"errors"
	"strings"
	"time"
)

// CheckStep is one step of a connection check.
type CheckStep struct {
	Step   string `json:"step"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// CheckResult is the outcome of the connection check. Nothing is sent.
type CheckResult struct {
	OK    bool        `json:"ok"`
	Steps []CheckStep `json:"steps"`
	LogID string      `json:"log_id"`
}

// Check tests the configured transport without sending anything: SMTP
// connects, signs in and signs out; Microsoft Graph fetches a token and, for
// a connected account, reads the account.
func (s *Service) Check(ctx context.Context, actor string) CheckResult {
	result := CheckResult{Steps: []CheckStep{}}
	st, err := s.load(ctx)
	if err != nil {
		result.Steps = append(result.Steps, CheckStep{Step: "settings", Detail: err.Error()})
		return s.finishCheck(ctx, st, actor, result)
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	missing := missingFields(st)
	result.Steps = append(result.Steps, CheckStep{Step: "complete", OK: len(missing) == 0, Detail: strings.Join(missing, ", ")})
	if len(missing) > 0 {
		return s.finishCheck(ctx, st, actor, result)
	}

	add := func(step string, err error) bool {
		entry := CheckStep{Step: step, OK: err == nil}
		if err != nil {
			entry.Detail = err.Error()
		}
		result.Steps = append(result.Steps, entry)
		return err == nil
	}

	switch st.Transport {
	case TransportSMTP:
		password, err := s.smtpPassword(st)
		if !add("secret", err) {
			break
		}
		add("smtp_session", s.smtpSession(ctx, st.SMTP.Host, st.SMTP.Port, st.SMTP.Security, st.SMTP.Auth, st.SMTP.Username, password, false))
	case TransportM365App:
		_, err := s.appToken(ctx, st)
		add("token", err)
	case TransportMSAccount:
		if st.Account.ConnectedRoute != st.Account.Route {
			add("route", errors.New("the route changed; reconnect the account"))
			break
		}
		token, err := s.accountToken(ctx, st)
		if !add("token", err) {
			break
		}
		if st.Account.ConnectedRoute == RouteSMTP {
			add("smtp_session", s.smtpSession(ctx, st.Account.SMTPHost, 587, "starttls", true, st.Account.Account, token, true))
		} else {
			_, err := s.graphMe(ctx, token)
			add("account", err)
		}
	}
	return s.finishCheck(ctx, st, actor, result)
}

func (s *Service) finishCheck(ctx context.Context, st stored, actor string, result CheckResult) CheckResult {
	result.OK = len(result.Steps) > 0
	message := ""
	for _, step := range result.Steps {
		if !step.OK {
			result.OK = false
			if message == "" {
				message = step.Step + ": " + step.Detail
			}
		}
	}
	s.recordCheck(context.WithoutCancel(ctx), result.OK, message)
	status := StatusChecked
	if !result.OK {
		status = StatusFailed
	}
	id, _ := s.writeLog(context.WithoutCancel(ctx), LogEntry{
		Kind: KindCheck, Trigger: "mail.check", ActorName: actor,
		FromEmail: st.FromEmail, FromName: st.FromName, Transport: st.Transport, Mode: st.Mode,
		Status: status, Attempts: 1, Response: message,
	})
	result.LogID = id
	return result
}

// smtpSession connects, signs in and signs out again.
func (s *Service) smtpSession(ctx context.Context, host string, port int, security string, auth bool, username, secret string, xoauth2 bool) error {
	client, err := s.smtpClient(host, port, security, auth, username, secret, xoauth2)
	if err != nil {
		return err
	}
	if err := client.DialWithContext(ctx); err != nil {
		return err
	}
	return client.Close()
}

// missingFields names what the chosen transport still needs.
func missingFields(st stored) []string {
	var missing []string
	need := func(value bool, name string) {
		if !value {
			missing = append(missing, name)
		}
	}
	if st.Transport != TransportMSAccount {
		need(st.FromEmail != "", "from_email")
		if st.FromEmail != "" && !validAddress(st.FromEmail) {
			missing = append(missing, "from_email_invalid")
		}
	}
	if st.ReplyTo != "" && !validAddress(st.ReplyTo) {
		missing = append(missing, "reply_to_invalid")
	}
	switch st.Transport {
	case TransportSMTP:
		need(st.SMTP.Host != "", "smtp_host")
		if st.SMTP.Auth {
			need(st.SMTP.Username != "", "smtp_username")
			need(st.SMTP.PasswordSet, "smtp_password")
			if st.SMTP.Security == "none" {
				missing = append(missing, "smtp_auth_without_encryption")
			}
		}
	case TransportM365App:
		need(st.M365.TenantID != "", "m365_tenant_id")
		need(st.M365.ClientID != "", "m365_client_id")
		need(st.M365.SecretSet, "m365_client_secret")
	case TransportMSAccount:
		need(st.Account.ClientID != "", "account_client_id")
		need(st.Account.SecretSet, "account_client_secret")
		need(st.Account.Connected, "account_connection")
	}
	return missing
}
