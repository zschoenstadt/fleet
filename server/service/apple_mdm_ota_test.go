package service

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fleetdm/fleet/v4/server/dev_mode"
	"github.com/fleetdm/fleet/v4/server/fleet"
	apple_mdm "github.com/fleetdm/fleet/v4/server/mdm/apple"
	"github.com/fleetdm/fleet/v4/server/mock"
	"github.com/jmoiron/sqlx"
	"github.com/smallstep/pkcs7"
	"github.com/stretchr/testify/require"
	"howett.net/plist"
)

// newOTATestSigner returns a certificate issued by ca, carrying binding unless it's nil.
func newOTATestSigner(t *testing.T, ca *x509.Certificate, caKey *rsa.PrivateKey, binding *apple_mdm.AppleMDMCertificateBindingExtension) *x509.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "Fleet Identity"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if binding != nil {
		ext, err := apple_mdm.BuildAppleMDMCertificateBindingExtension(*binding)
		require.NoError(t, err)
		tmpl.ExtraExtensions = []pkix.Extension{ext}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func TestMDMAppleProcessOTAEnrollmentSCEPChallenges(t *testing.T) {
	const (
		secret = "enroll-secret"
		udid   = "phase1-udid"
		serial = "phase1-serial"
	)
	ca, caKey, err := apple_mdm.NewSCEPCACertKey()
	require.NoError(t, err)

	newDS := func() *mock.Store {
		ds := new(mock.Store)
		ds.AppConfigFunc = func(ctx context.Context) (*fleet.AppConfig, error) {
			return &fleet.AppConfig{ServerSettings: fleet.ServerSettings{ServerURL: "https://fleet.example.com"}}, nil
		}
		ds.VerifyEnrollSecretFunc = func(ctx context.Context, s string) (*fleet.EnrollSecret, error) {
			return &fleet.EnrollSecret{Secret: s}, nil
		}
		ds.GetAllMDMConfigAssetsByNameFunc = func(ctx context.Context, names []fleet.MDMAssetName, _ sqlx.QueryerContext) (map[fleet.MDMAssetName]fleet.MDMConfigAsset, error) {
			return map[fleet.MDMAssetName]fleet.MDMConfigAsset{
				fleet.MDMAssetCACert: {Name: fleet.MDMAssetCACert, Value: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})},
			}, nil
		}
		ds.NewAppleSCEPChallengeFunc = func(ctx context.Context, info fleet.AppleSCEPChallengeInfo, ttl time.Duration) (string, error) {
			return "minted-challenge", nil
		}
		return ds
	}

	t.Run("phase 1 hands out a challenge bound to the MachineInfo identity", func(t *testing.T) {
		// treats the test signer as Apple's device CA, which marks phase 1
		dev_mode.SetOverride("FLEET_DEV_MDM_APPLE_DISABLE_DEVICE_INFO_CERT_VERIFY", "1", t)
		ds := newDS()
		var minted fleet.AppleSCEPChallengeInfo
		var mintedTTL time.Duration
		ds.NewAppleSCEPChallengeFunc = func(ctx context.Context, info fleet.AppleSCEPChallengeInfo, ttl time.Duration) (string, error) {
			minted, mintedTTL = info, ttl
			return "minted-challenge", nil
		}
		svc, ctx := newTestService(t, ds, nil, nil)

		signer := newOTATestSigner(t, ca, caKey, nil)
		resp, err := svc.MDMAppleProcessOTAEnrollment(ctx, []*x509.Certificate{signer}, signer, secret, "", false,
			fleet.MDMAppleMachineInfo{UDID: udid, Serial: serial})
		require.NoError(t, err)
		require.Contains(t, string(resp), "minted-challenge")
		require.Equal(t, fleet.AppleSCEPChallengeInfo{Purpose: fleet.AppleMDMCertPurposeOTAPhaseOne, UUID: new(udid), Serial: new(serial)}, minted)
		require.Equal(t, fleet.AppleSCEPEnrollmentChallengeTTL, mintedTTL)
	})

	phaseOne := &apple_mdm.AppleMDMCertificateBindingExtension{Purpose: fleet.AppleMDMCertPurposeOTAPhaseOne, UDID: new(udid), Serial: new(serial)}
	t.Run("phase 2 iPad removal password", func(t *testing.T) {
		signer := newOTATestSigner(t, ca, caKey, phaseOne)
		apns, _, err := generateCertWithAPNsTopic()
		require.NoError(t, err)
		ds := newDS()
		getAssets := ds.GetAllMDMConfigAssetsByNameFunc
		ds.GetAllMDMConfigAssetsByNameFunc = func(ctx context.Context, names []fleet.MDMAssetName, q sqlx.QueryerContext) (map[fleet.MDMAssetName]fleet.MDMConfigAsset, error) {
			assets, err := getAssets(ctx, names, q)
			assets[fleet.MDMAssetAPNSCert] = fleet.MDMConfigAsset{Value: apns}
			assets[fleet.MDMAssetCAKey] = fleet.MDMConfigAsset{Value: pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(caKey)})}
			return assets, err
		}
		ds.IngestMDMAppleDeviceFromOTAEnrollmentFunc = func(context.Context, *uint, string, fleet.MDMAppleMachineInfo, fleet.PersonalEnrollmentType) (string, error) {
			return "", nil
		}
		ds.InsertAppleSoftwareUpdateDeviceIDFunc = func(context.Context, string, string) error { return nil }
		svc, ctx := newTestService(t, ds, nil, nil)
		enroll := func(product string, personal bool) ([]byte, error) {
			return svc.MDMAppleProcessOTAEnrollment(ctx, []*x509.Certificate{signer}, signer, secret, "", personal,
				fleet.MDMAppleMachineInfo{UDID: udid, Serial: serial, Product: product})
		}
		const password = `test<&"'</string><key>Injected</key>`
		path := filepath.Join(t.TempDir(), "removal")
		t.Setenv("FLEET_MDM_IPAD_REMOVAL_PASSWORD_FILE", "")
		stock, err := enroll("iPad14,1", false)
		require.NoError(t, err)
		original, err := pkcs7.Parse(stock)
		require.NoError(t, err)
		require.NotContains(t, string(original.Content), "Removal")
		t.Setenv("FLEET_MDM_IPAD_REMOVAL_PASSWORD_FILE", path)
		for _, product := range []string{"iPhone15,2", "MacBookPro18,4"} {
			resp, err := enroll(product, false)
			require.NoError(t, err)
			unchanged, err := pkcs7.Parse(resp)
			require.NoError(t, err)
			require.Equal(t, original.Content, unchanged.Content)
		}
		personal, err := enroll("iPad14,1", true)
		require.NoError(t, err)
		byod, err := pkcs7.Parse(personal)
		require.NoError(t, err)
		require.NotContains(t, string(byod.Content), "RemovalPassword")
		_, err = enroll("", false)
		require.ErrorContains(t, err, "missing product")
		resp, err := enroll("iPad14,1", false)
		require.ErrorContains(t, err, "cannot read iPad removal password")
		require.Nil(t, resp)
		require.NoError(t, os.WriteFile(path, []byte(" \n"), 0600))
		resp, err = enroll("iPad14,1", false)
		require.ErrorContains(t, err, "invalid iPad removal password")
		require.Nil(t, resp)
		require.NoError(t, os.WriteFile(path, []byte(password+"\r\n"), 0600))
		resp, err = enroll("iPad14,1", false)
		require.NoError(t, err)
		signed, err := pkcs7.Parse(resp)
		require.NoError(t, err)
		require.NoError(t, signed.Verify())
		var got, want map[string]any
		_, err = plist.Unmarshal(signed.Content, &got)
		require.NoError(t, err)
		_, err = plist.Unmarshal(original.Content, &want)
		require.NoError(t, err)
		require.Equal(t, true, got["HasRemovalPasscode"])
		payloads := got["PayloadContent"].([]any)
		require.Len(t, payloads, 3)
		removal := payloads[2].(map[string]any)
		require.Equal(t, "com.apple.profileRemovalPassword", removal["PayloadType"])
		require.Equal(t, password, removal["RemovalPassword"])
		require.NotContains(t, removal, "Injected")
		delete(got, "HasRemovalPasscode")
		got["PayloadContent"] = payloads[:2]
		require.Equal(t, want, got)
	})
	rejected := []struct {
		name       string
		binding    *apple_mdm.AppleMDMCertificateBindingExtension
		deviceInfo fleet.MDMAppleMachineInfo
	}{
		{"signer without a binding", nil, fleet.MDMAppleMachineInfo{UDID: udid, Serial: serial}},
		{"signer with another purpose", &apple_mdm.AppleMDMCertificateBindingExtension{Purpose: fleet.AppleMDMCertPurposeADE, UDID: new(udid), Serial: new(serial)}, fleet.MDMAppleMachineInfo{UDID: udid, Serial: serial}},
		{"device info claims another UDID", phaseOne, fleet.MDMAppleMachineInfo{UDID: "other-udid", Serial: serial}},
		{"device info claims another serial", phaseOne, fleet.MDMAppleMachineInfo{UDID: udid, Serial: "other-serial"}},
	}
	for _, c := range rejected {
		t.Run("phase 2 rejects "+c.name, func(t *testing.T) {
			ds := newDS()
			svc, ctx := newTestService(t, ds, nil, nil)

			signer := newOTATestSigner(t, ca, caKey, c.binding)
			_, err := svc.MDMAppleProcessOTAEnrollment(ctx, []*x509.Certificate{signer}, signer, secret, "", false, c.deviceInfo)
			var statusErr interface{ StatusCode() int }
			require.ErrorAs(t, err, &statusErr)
			require.Equal(t, http.StatusForbidden, statusErr.StatusCode())
			require.False(t, ds.IngestMDMAppleDeviceFromOTAEnrollmentFuncInvoked)
			require.False(t, ds.NewAppleSCEPChallengeFuncInvoked)
		})
	}
}
