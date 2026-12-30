TARGET = PL27Settings.dylib
CC = clang

CFLAGS = -Isrc -isysroot $(shell xcrun --sdk iphoneos --show-sdk-path) -arch arm64 -arch arm64e -miphoneos-version-min=15.0 -fobjc-arc -O2 -Wall -Wextra
LDFLAGS = -dynamiclib -install_name /var/jb/usr/lib/TweakInject/PL27Settings.dylib -framework Foundation -framework UIKit

all: $(TARGET) sign

sign: $(TARGET)
	@ldid -Cadhoc -S $^

$(TARGET): src/PL27Settings.m
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

clean:
	@rm -f $(TARGET)
	@rm -f pl27-settings.deb

package: all
	@mkdir -p .package/DEBIAN
	@mkdir -p .package/var/jb/usr/lib/TweakInject
	@cp control .package/DEBIAN/control
	@install -m 755 $(TARGET) .package/var/jb/usr/lib/TweakInject/$(TARGET)
	@install -m 644 PL27Settings.plist .package/var/jb/usr/lib/TweakInject/PL27Settings.plist
	@dpkg-deb --root-owner-group -Zzstd -b .package ./pl27-settings.deb
	@rm -rf .package

.PHONY: all sign clean package

