package mobileconfig

import (
	"errors"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"howett.net/plist"
)

// IPadRemovalEnabled matches the operator's list of supervised Company-owned
// OTA iPads. Renewals don't retain proof of supervision or the original route.
func IPadRemovalEnabled(udid string) bool {
	for id := range strings.SplitSeq(os.Getenv("FLEET_MDM_IPAD_REMOVAL_UDIDS"), ",") {
		if udid != "" && strings.EqualFold(strings.TrimSpace(id), udid) {
			return true
		}
	}
	return false
}

// WithIPadRemovalPassword is only for the final in-memory profile, immediately
// before signing. Never enqueue its result.
func WithIPadRemovalPassword(profile []byte, udid string) ([]byte, error) {
	if !IPadRemovalEnabled(udid) {
		return nil, errors.New("iPad removal password not enabled for this device")
	}
	data, err := os.ReadFile(os.Getenv("FLEET_MDM_IPAD_REMOVAL_PASSWORD_FILE"))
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
