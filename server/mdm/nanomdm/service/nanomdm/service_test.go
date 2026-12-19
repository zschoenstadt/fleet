package nanomdm

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fleetdm/fleet/v4/server/contexts/ctxdb"
	"github.com/fleetdm/fleet/v4/server/fleet"
	apple_mdm "github.com/fleetdm/fleet/v4/server/mdm/apple"
	"github.com/fleetdm/fleet/v4/server/mdm/nanomdm/mdm"
	mock "github.com/fleetdm/fleet/v4/server/mock/mdm"
	"github.com/jmoiron/sqlx"
	"github.com/micromdm/nanolib/log"
	"github.com/smallstep/pkcs7"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"howett.net/plist"
)

func TestIPadRemovalRenewal(t *testing.T) {
	const password = `synthetic<&"$FLEET_SECRET_TEST`
	marker := fleet.HostSecretPlaceholder(fleet.HostSecretIPadSCEPChallenge)
	queued, err := apple_mdm.GenerateEnrollmentProfileMobileconfig("Test", "https://example.org", marker, "topic", apple_mdm.MDMAccessRightAll, false)
	require.NoError(t, err)
	ca, key, err := apple_mdm.NewSCEPCACertKey()
	require.NoError(t, err)
	for _, tc := range []struct {
		name, device, secret, failure string
	}{
		{"first iPad", "first", password, ""},
		{"second iPad", "second", password + "\n", ""},
		{"disabled after queueing", "first", password, "target"},
		{"missing", "first", "", "cannot read"},
		{"unreadable", "first", "", "cannot read"},
		{"empty", "first", "", "invalid"},
		{"blank", "first", " \t\n", "invalid"},
		{"multiple lines", "first", "first\nsecond", "invalid"},
		{"invalid XML", "first", "invalid\x00", "invalid"},
		{"invalid UTF-8", "first", "\xff", "invalid"},
		{"signing failure", "first", password, "could not sign"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "removal")
			if tc.name == "disabled after queueing" {
				path = ""
			} else if tc.name == "unreadable" {
				path = t.TempDir()
			} else if tc.name != "missing" {
				require.NoError(t, os.WriteFile(path, []byte(tc.secret), 0600))
			}
			t.Setenv("FLEET_MDM_IPAD_REMOVAL_PASSWORD_FILE", path)
			ds := new(mock.MDMAppleStore)
			ds.RetrieveNextCommandFunc = func(*mdm.Request, bool) (*mdm.CommandWithSubtype, error) {
				cmd := &mdm.CommandWithSubtype{Subtype: mdm.CommandSubtypeProfileWithSecrets}
				cmd.CommandUUID, cmd.Command.Command.RequestType, cmd.Raw = "renew", "InstallProfile", queued
				return cmd, nil
			}
			ds.ExpandEmbeddedSecretsFunc = func(_ context.Context, raw string) (string, error) { return raw, nil }
			ds.ExpandHostSecretsFunc = func(_ context.Context, raw, device string) (string, error) {
				require.Equal(t, tc.device, device)
				require.NotContains(t, raw, "RemovalPassword")
				return strings.ReplaceAll(raw, fleet.HostSecretPlaceholder(fleet.HostSecretSCEPChallenge), "challenge-"+device), nil
			}
			ds.GetAllMDMConfigAssetsByNameFunc = func(context.Context, []fleet.MDMAssetName, sqlx.QueryerContext) (map[fleet.MDMAssetName]fleet.MDMConfigAsset, error) {
				if tc.failure == "could not sign" {
					return nil, errors.New(password)
				}
				return map[fleet.MDMAssetName]fleet.MDMConfigAsset{
					fleet.MDMAssetCACert: {Value: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})},
					fleet.MDMAssetCAKey:  {Value: pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})},
				}, nil
			}
			var failure *mdm.CommandResults
			ds.StoreCommandReportFunc = func(_ *mdm.Request, result *mdm.CommandResults) error {
				if result.Status == "Error" {
					failure = result
				}
				return nil
			}
			s := New(ds, WithProfileService(apple_mdm.NewMDMAppleCommander(ds, nil)))
			cmd, err := s.CommandAndReportResults(&mdm.Request{Context: t.Context()}, &mdm.CommandResults{
				Enrollment: mdm.Enrollment{UDID: tc.device}, Status: "Idle",
			})
			require.NoError(t, err)
			require.NotContains(t, string(queued), "RemovalPassword")
			if tc.failure != "" {
				require.Nil(t, cmd)
				require.NotNil(t, failure)
				require.Contains(t, failure.ErrorChain[0].LocalizedDescription, tc.failure)
				require.NotContains(t, string(failure.Raw), "synthetic")
				if path != "" {
					require.NotContains(t, string(failure.Raw), path)
				}
				return
			}
			require.Nil(t, failure)
			require.NotNil(t, cmd)
			var install struct {
				Command struct{ Payload []byte }
			}
			_, err = plist.Unmarshal(cmd.Raw, &install)
			require.NoError(t, err)
			signed, err := pkcs7.Parse(install.Command.Payload)
			require.NoError(t, err)
			require.NoError(t, signed.Verify())
			var profile map[string]any
			_, err = plist.Unmarshal(signed.Content, &profile)
			require.NoError(t, err)
			require.NotContains(t, profile, "PayloadRemovalDisallowed")
			require.NotContains(t, string(signed.Content), apple_mdm.FleetEnrollmentSubjectOU)
			require.Contains(t, string(signed.Content), "challenge-"+tc.device)
			payloads := profile["PayloadContent"].([]any)
			require.Len(t, payloads, 3)
			require.Equal(t, password, payloads[2].(map[string]any)["RemovalPassword"])
		})
	}
}

func TestCommandAndReportResultsPrimaryDBUse(t *testing.T) {
	ds := new(mock.MDMAppleStore)

	enrollID := &mdm.EnrollID{
		ID:   "1",
		Type: mdm.Device,
	}
	s := Service{
		logger: log.NopLogger,
		store:  ds,
		normalizer: func(e *mdm.Enrollment) *mdm.EnrollID {
			return enrollID
		},
	}
	ds.StoreCommandReportFunc = func(r *mdm.Request, report *mdm.CommandResults) error {
		return nil
	}
	var primaryRequired bool
	ds.RetrieveNextCommandFunc = func(r *mdm.Request, skipNotNow bool) (*mdm.CommandWithSubtype, error) {
		assert.Equal(t, primaryRequired, ctxdb.IsPrimaryRequired(r.Context))
		return nil, nil
	}

	mdmRequest := &mdm.Request{
		Context: context.Background(),
	}
	mdmCommandResults := &mdm.CommandResults{
		Status: "Idle",
	}
	// We don't use primary DB with "Idle" status because we don't update the status of existing commands
	cmd, err := s.CommandAndReportResults(mdmRequest, mdmCommandResults)
	require.NoError(t, err)
	require.Nil(t, cmd)

	// We use primary DB with non-"Idle" status
	mdmCommandResults = &mdm.CommandResults{
		Status: "Acknowledge",
	}
	primaryRequired = true
	cmd, err = s.CommandAndReportResults(mdmRequest, mdmCommandResults)
	require.NoError(t, err)
	require.Nil(t, cmd)

}

func TestCommandAndReportResultsRotateFileVaultKeyExpansion(t *testing.T) {
	const hostUUID = "host-uuid-1"
	placeholder := fleet.HostSecretPlaceholder(fleet.HostSecretFileVaultKey)
	raw := `<plist><dict><key>Password</key><string>` + placeholder + `</string></dict></plist>`

	newService := func(ds *mock.MDMAppleStore) *Service {
		ds.StoreCommandReportFunc = func(r *mdm.Request, report *mdm.CommandResults) error { return nil }
		ds.ExpandEmbeddedSecretsFunc = func(ctx context.Context, document string) (string, error) { return document, nil }
		ds.RetrieveNextCommandFunc = func(r *mdm.Request, skipNotNow bool) (*mdm.CommandWithSubtype, error) {
			cmd := &mdm.CommandWithSubtype{CommandUUID: "cmd-1", Raw: []byte(raw)}
			cmd.Command.Command.RequestType = fleet.RotateFileVaultKeyCmdName
			return cmd, nil
		}
		enrollID := &mdm.EnrollID{ID: hostUUID, Type: mdm.Device}
		return &Service{
			logger:     log.NopLogger,
			store:      ds,
			normalizer: func(e *mdm.Enrollment) *mdm.EnrollID { return enrollID },
		}
	}
	results := func() *mdm.CommandResults {
		return &mdm.CommandResults{UDID: hostUUID, Status: "Idle"}
	}

	t.Run("expands the current key", func(t *testing.T) {
		ds := new(mock.MDMAppleStore)
		ds.ExpandHostSecretsFunc = func(ctx context.Context, document string, enrollmentID string) (string, error) {
			require.Equal(t, hostUUID, enrollmentID)
			return strings.ReplaceAll(document, placeholder, "ABCD-EFGH"), nil
		}
		cmd, err := newService(ds).CommandAndReportResults(&mdm.Request{Context: t.Context()}, results())
		require.NoError(t, err)
		require.NotNil(t, cmd)
		require.Contains(t, string(cmd.Raw), "ABCD-EFGH")
		require.NotContains(t, string(cmd.Raw), placeholder)
		require.False(t, ds.SetDiskEncryptionKeyRotationFailedFuncInvoked)
	})

	t.Run("expansion failure fails the rotation", func(t *testing.T) {
		ds := new(mock.MDMAppleStore)
		newSvc := newService(ds)
		ds.ExpandHostSecretsFunc = func(ctx context.Context, document string, enrollmentID string) (string, error) {
			return "", errors.New("decrypting disk encryption key")
		}
		var stored []*mdm.CommandResults
		ds.StoreCommandReportFunc = func(r *mdm.Request, report *mdm.CommandResults) error {
			stored = append(stored, report)
			return nil
		}
		ds.SetDiskEncryptionKeyRotationFailedFunc = func(ctx context.Context, gotHostUUID, commandUUID, errorMsg string) error {
			require.Equal(t, hostUUID, gotHostUUID)
			require.Equal(t, "cmd-1", commandUUID)
			require.Contains(t, errorMsg, "decrypting disk encryption key")
			return nil
		}
		cmd, err := newSvc.CommandAndReportResults(&mdm.Request{Context: t.Context()}, results())
		require.NoError(t, err)
		require.Nil(t, cmd)
		require.True(t, ds.SetDiskEncryptionKeyRotationFailedFuncInvoked)
		require.Len(t, stored, 2)
		require.Equal(t, "cmd-1", stored[1].CommandUUID)
		require.Equal(t, "Error", stored[1].Status)
		// nano_command_results.result is NOT NULL; an empty body fails the insert
		// and leaves the command at the head of the queue.
		decoded, err := mdm.DecodeCommandResults(stored[1].Raw)
		require.NoError(t, err)
		require.Equal(t, "cmd-1", decoded.CommandUUID)
		require.Equal(t, "Error", decoded.Status)
		require.Len(t, decoded.ErrorChain, 1)
		require.Contains(t, decoded.ErrorChain[0].LocalizedDescription, "decrypting disk encryption key")
	})
}

func TestCommandAndReportResultsHostSecretExpansionFailure(t *testing.T) {
	const hostUUID = "host-uuid-1"
	ds := new(mock.MDMAppleStore)
	var stored []*mdm.CommandResults
	ds.StoreCommandReportFunc = func(r *mdm.Request, report *mdm.CommandResults) error {
		stored = append(stored, report)
		return nil
	}
	ds.ExpandEmbeddedSecretsFunc = func(ctx context.Context, document string) (string, error) { return document, nil }
	ds.RetrieveNextCommandFunc = func(r *mdm.Request, skipNotNow bool) (*mdm.CommandWithSubtype, error) {
		cmd := &mdm.CommandWithSubtype{CommandUUID: "cmd-1", Raw: []byte("<plist/>")}
		cmd.Command.Command.RequestType = fleet.SetRecoveryLockCmdName
		return cmd, nil
	}
	ds.ExpandHostSecretsFunc = func(ctx context.Context, document string, enrollmentID string) (string, error) {
		return "", errors.New("pending recovery lock password not found")
	}
	ds.SetRecoveryLockFailedFunc = func(ctx context.Context, gotHostUUID, commandUUID, errorMsg string) error { return nil }
	enrollID := &mdm.EnrollID{ID: hostUUID, Type: mdm.Device}
	s := &Service{
		logger:     log.NopLogger,
		store:      ds,
		normalizer: func(e *mdm.Enrollment) *mdm.EnrollID { return enrollID },
	}

	cmd, err := s.CommandAndReportResults(&mdm.Request{Context: t.Context()}, &mdm.CommandResults{
		UDID:   hostUUID,
		Status: "Idle",
	})
	require.NoError(t, err)
	require.Nil(t, cmd)
	require.True(t, ds.SetRecoveryLockFailedFuncInvoked)

	// The first report is the device's Idle; the second is the failure Fleet records.
	require.Len(t, stored, 2)
	// nano_command_results.result is NOT NULL, so an empty body fails the insert
	// and the command is served again on every check-in.
	decoded, err := mdm.DecodeCommandResults(stored[1].Raw)
	require.NoError(t, err)
	require.Equal(t, "cmd-1", decoded.CommandUUID)
	require.Equal(t, "Error", decoded.Status)
	require.Len(t, decoded.ErrorChain, 1)
	require.Contains(t, decoded.ErrorChain[0].LocalizedDescription, "pending recovery lock password not found")
}
