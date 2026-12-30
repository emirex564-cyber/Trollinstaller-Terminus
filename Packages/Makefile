all:
	@$(MAKE) -C libkrw-provider package
	@$(MAKE) -C libroot package
	@$(MAKE) -C basebin-link package
	@$(MAKE) -C pl27-settings package

clean:
	@$(MAKE) -C libkrw-provider clean
	@$(MAKE) -C libroot clean
	@$(MAKE) -C basebin-link clean
	@$(MAKE) -C pl27-settings clean

.PHONY: clean