package mobileconfig

import (
	"errors"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"howett.net/plist"
)

const iPadRemovalPasswordFile = "FLEET_MDM_IPAD_REMOVAL_PASSWORD_FILE"

// IPadRemovalEnabled checks configuration, not readability. A broken mount
// must fail delivery rather than silently generate an unprotected profile.
func IPadRemovalEnabled() bool {
	return os.Getenv(iPadRemovalPasswordFile) != ""
}

// WithIPadRemovalPassword is only for the final in-memory profile, immediately
// before signing. Never enqueue its result.
func WithIPadRemovalPassword(profile []byte) ([]byte, error) {
	data, err := os.ReadFile(os.Getenv(iPadRemovalPasswordFile))
	if err != nil {
		return nil, errors.New("cannot read iPad removal password")
	}
	password, newline := strings.CutSuffix(string(data), "\n")
	if newline {
		password = strings.TrimSuffix(password, "\r")
	}
	if strings.TrimSpace(password) == "" || !utf8.ValidString(password) ||
		strings.IndexFunc(password, unicode.IsControl) >= 0 || strings.ContainsAny(password, "\ufffe\uffff") {
		return nil, errors.New("invalid iPad removal password")
	}

	var config map[string]any
	if _, err := plist.Unmarshal(profile, &config); err != nil {
		return nil, errors.New("invalid iPad enrollment profile")
	}
	payloads, ok := config["PayloadContent"].([]any)
	if !ok || len(payloads) != 2 || config["PayloadType"] != "Configuration" || config["PayloadRemovalDisallowed"] != nil {
		return nil, errors.New("unexpected iPad enrollment profile")
	}
	scep, _ := payloads[0].(map[string]any)
	mdm, _ := payloads[1].(map[string]any)
	content, _ := scep["PayloadContent"].(map[string]any)
	challenge, _ := content["Challenge"].(string)
	if scep["PayloadType"] != SCEPPayloadType || challenge == "" || strings.HasPrefix(challenge, "$") ||
		mdm["PayloadType"] != "com.apple.mdm" || mdm["PayloadIdentifier"] != FleetEnrollmentPayloadIdentifier || mdm["EnrollmentMode"] != nil {
		return nil, errors.New("expected standard SCEP device enrollment")
	}
	config["HasRemovalPasscode"] = true
	config["PayloadContent"] = append(payloads, map[string]any{
		"PayloadType":       "com.apple.profileRemovalPassword",
		"PayloadIdentifier": "com.fleetdm.fleet.mdm.apple.removal-password",
		"PayloadUUID":       "7AF35BB2-C5E7-42AB-8B47-AE0D011F665F",
		"PayloadVersion":    1,
		"RemovalPassword":   password,
	})
	out, err := plist.Marshal(config, plist.XMLFormat)
	if err != nil {
		return nil, errors.New("cannot encode iPad enrollment profile")
	}
	return out, nil
}
