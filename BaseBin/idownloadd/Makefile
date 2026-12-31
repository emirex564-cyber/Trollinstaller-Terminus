OUTPUT_NAME = idownloadd

build: $(OUTPUT_NAME)
$(OUTPUT_NAME):
	@ldid -Cadhoc -Sentitlements.plist $(OUTPUT_NAME)

clean:
	@rm -f $(OUTPUT_NAME)

default: build
