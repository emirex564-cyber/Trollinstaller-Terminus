MACOS ?= 0
ENTITLEMENTS_ARG = MachOMerger.entitlements

all: MachOMerger

MachOMerger: FORCE
	@cp /home/superbot/work/swiftdeps/build/MachOMerger MachOMerger
	@ldid -SMachOMerger.entitlements MachOMerger

clean:
	rm -f MachOMerger

FORCE: ;
