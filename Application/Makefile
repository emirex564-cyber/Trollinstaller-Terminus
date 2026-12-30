.PHONY: all clean build_clean

all: Zenmine.ipa

Zenmine.ipa: build/Build/Products/Debug-iphoneos/Zenmine.app
	@echo Ad-Hoc signing Zenmine
	xattr -rc build/Build/Products/Debug-iphoneos/Zenmine.app
	ldid -SDopamine/Dopamine.entitlements build/Build/Products/Debug-iphoneos/Zenmine.app/Zenmine
	ldid -s build/Build/Products/Debug-iphoneos/Zenmine.app
	rm -rf Payload Zenmine.ipa
	mkdir Payload
	cp -r build/Build/Products/Debug-iphoneos/Zenmine.app Payload/Zenmine.app
	zip -Ar Zenmine.ipa Payload
	rm -rf Payload
	rm -rf Zenmine.tipa
	cp Zenmine.ipa Zenmine.tipa

ifeq ($(NIGHTLY), 1)
build/Build/Products/Debug-iphoneos/Zenmine.app: FORCE
	xcodebuild -scheme Dopamine -derivedDataPath build -destination 'generic/platform=iOS' CODE_SIGN_IDENTITY="" CODE_SIGNING_REQUIRED=NO GCC_PREPROCESSOR_DEFINITIONS='NIGHTLY=1 COMMIT_HASH=\"$(COMMIT_HASH)\"'
else
build/Build/Products/Debug-iphoneos/Zenmine.app: FORCE
	xcodebuild -scheme Dopamine -derivedDataPath build -destination 'generic/platform=iOS' CODE_SIGN_IDENTITY="" CODE_SIGNING_REQUIRED=NO
endif

clean:
	rm -rf build Payload Zenmine.ipa Zenmine.tipa

build_clean:
	rm -rf Payload build

FORCE: ;