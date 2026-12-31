//go:build unix && !noios

package main

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// signAgain gives an app a new signature without its source: Xcode makes a
// little app by the same name, only so that Apple hands out a new profile, and
// the app is signed with that.
func signAgain(w io.Writer, app, id, team, stub string) error {
	if m, _ := filepath.Glob(filepath.Join(app, "PlugIns", "*.appex")); len(m) > 0 {
		return errors.New("it has extensions, which need a profile each: only its source can renew it")
	}
	os.RemoveAll(stub)
	defer os.RemoveAll(stub)
	proj := filepath.Join(stub, "Stub.xcodeproj")
	if err := os.MkdirAll(proj, 0o700); err != nil {
		return err
	}
	os.WriteFile(filepath.Join(stub, "main.c"), []byte("int main(void) { return 0; }\n"), 0o600)
	if err := os.WriteFile(filepath.Join(proj, "project.pbxproj"), []byte(strings.NewReplacer("{{ID}}", id, "{{TEAM}}", team).Replace(stubProject)), 0o600); err != nil {
		return err
	}
	name, args := awake("xcodebuild", "-project", proj, "-target", "Stub", "-configuration", "Release", "-sdk", "iphoneos",
		"-allowProvisioningUpdates", "-allowProvisioningDeviceRegistration", "SYMROOT="+filepath.Join(stub, "out"), "OBJROOT="+filepath.Join(stub, "tmp"), "build")
	if err := runLogged(w, 20*time.Minute, stub, nil, name, args...); err != nil {
		return err
	}
	made := filepath.Join(stub, "out", "Release-iphoneos", "Stub.app")
	b, err := os.ReadFile(filepath.Join(made, "embedded.mobileprovision"))
	if err != nil {
		return err
	}
	// what the app may do stays as it is; the certificate is the one Xcode took
	rights, err := exec.Command("codesign", "-d", "--entitlements", "-", "--xml", app).Output()
	if err != nil || len(rights) == 0 {
		return fmt.Errorf("reading its entitlements: %v", err)
	}
	ent := filepath.Join(stub, "entitlements.plist")
	if err := os.WriteFile(ent, rights, 0o600); err != nil {
		return err
	}
	if err := runLogged(w, time.Minute, stub, nil, "codesign", "-d", "--extract-certificates="+filepath.Join(stub, "cert"), made); err != nil {
		return err
	}
	der, err := os.ReadFile(filepath.Join(stub, "cert0"))
	if err != nil {
		return err
	}
	cert := sha1Hex(der)
	if err := os.WriteFile(filepath.Join(app, "embedded.mobileprovision"), b, 0o644); err != nil {
		return err
	}
	inside, _ := filepath.Glob(filepath.Join(app, "Frameworks", "*"))
	for _, f := range inside { // from the inside out: another computer may have signed these
		if strings.HasSuffix(f, ".framework") || strings.HasSuffix(f, ".dylib") {
			if err := runLogged(w, time.Minute, stub, nil, "codesign", "--force", "--sign", cert, "--preserve-metadata=identifier,entitlements", f); err != nil {
				return err
			}
		}
	}
	return runLogged(w, 5*time.Minute, stub, nil, "codesign", "--force", "--sign", cert, "--entitlements", ent, "--generate-entitlement-der", app)
}

func sha1Hex(b []byte) string { // how codesign names a certificate
	s := sha1.Sum(b)
	return hex.EncodeToString(s[:])
}

func hashOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// stubProject is the least Xcode project that makes an app: one C file, signed
// automatically. Only its profile is of use (signAgain).
const stubProject = `// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		A00000000000000000000001 = {isa = PBXProject; attributes = {LastUpgradeCheck = 1600; }; buildConfigurationList = A00000000000000000000002; compatibilityVersion = "Xcode 14.0"; developmentRegion = en; hasScannedForEncodings = 0; knownRegions = (en, Base); mainGroup = A00000000000000000000003; productRefGroup = A00000000000000000000004; projectDirPath = ""; projectRoot = ""; targets = (A00000000000000000000005); };
		A00000000000000000000002 = {isa = XCConfigurationList; buildConfigurations = (A00000000000000000000006); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };
		A00000000000000000000003 = {isa = PBXGroup; children = (A00000000000000000000007, A00000000000000000000004); sourceTree = "<group>"; };
		A00000000000000000000004 = {isa = PBXGroup; children = (A00000000000000000000008); name = Products; sourceTree = "<group>"; };
		A00000000000000000000005 = {isa = PBXNativeTarget; buildConfigurationList = A00000000000000000000009; buildPhases = (A0000000000000000000000A); buildRules = (); dependencies = (); name = Stub; productName = Stub; productReference = A00000000000000000000008; productType = "com.apple.product-type.application"; };
		A00000000000000000000006 = {isa = XCBuildConfiguration; buildSettings = {SDKROOT = iphoneos; }; name = Release; };
		A00000000000000000000007 = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.c; path = main.c; sourceTree = "<group>"; };
		A00000000000000000000008 = {isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = Stub.app; sourceTree = BUILT_PRODUCTS_DIR; };
		A00000000000000000000009 = {isa = XCConfigurationList; buildConfigurations = (A0000000000000000000000B); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };
		A0000000000000000000000A = {isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (A0000000000000000000000C); runOnlyForDeploymentPostprocessing = 0; };
		A0000000000000000000000B = {isa = XCBuildConfiguration; buildSettings = {CODE_SIGN_STYLE = Automatic; DEVELOPMENT_TEAM = "{{TEAM}}"; GENERATE_INFOPLIST_FILE = YES; IPHONEOS_DEPLOYMENT_TARGET = 16.0; PRODUCT_BUNDLE_IDENTIFIER = "{{ID}}"; PRODUCT_NAME = "$(TARGET_NAME)"; TARGETED_DEVICE_FAMILY = "1,2"; }; name = Release; };
		A0000000000000000000000C = {isa = PBXBuildFile; fileRef = A00000000000000000000007; };
	};
	rootObject = A00000000000000000000001;
}
`
