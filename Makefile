# The sealed layer without WebKit: its core, its tests and the format's vectors.
#
# macOS with the Xcode command line tools. Nothing else is needed and nothing of ours is
# linked in: the seal is the stub below, so every test that needs a ticket signs its own.
#
#   make            the core library, build/libBPSealedCore.a
#   make test       every test, each in its own folder under build/data
#   make clean
#
# The tests and their flags are the ones the engine build runs with the layer, so a failure here
# is a failure there.

CORE := core
SEAL := seal
BUILD := build
LIB := $(BUILD)/libBPSealedCore.a

INCLUDES := -I $(CORE) -I $(CORE)/include -I $(SEAL)
CORE_FLAGS := -std=c++2b -O3 -DNDEBUG -fno-exceptions -fno-rtti -fno-common \
	-fvisibility=hidden -fvisibility-inlines-hidden -fstrict-aliasing
TEST_FLAGS := -std=c++2b -O2
FRAMEWORKS := -lsqlite3 -framework Security -framework CoreFoundation -framework Foundation -framework Network

SOURCES := $(shell find $(CORE) -type f \( -name '*.cpp' -o -name '*.mm' \) | sort)
OBJECTS := $(foreach src,$(SOURCES),$(BUILD)/obj/$(subst /,_,$(src)).o)
# The pass/fail suites; the engine build runs the same ones with the layer.
TESTS := control file-test home-network hsts-test media-keys-dir member-trust network-front network-route \
	opfs-test store-cut store-fork store-gate ticket-claims ticket-gate traffic-counter trust-fetch \
	vectors-test vfs-test write-right
TEST_BINS := $(foreach t,$(TESTS),$(BUILD)/tests/$(t))

CXX := xcrun clang++

.PHONY: all test bench demo clean
all: $(LIB)

$(BUILD)/obj $(BUILD)/tests $(BUILD)/data:
	@mkdir -p $@

# One rule per source, because the object name flattens a path and make cannot map it back.
define CORE_RULE
$(BUILD)/obj/$(subst /,_,$(1)).o: $(1) | $(BUILD)/obj
	@mkdir -p $$(@D)
	$(CXX) $(if $(filter %.mm,$(1)),-x objective-c++ -fobjc-arc,) $(CORE_FLAGS) $(INCLUDES) -c $(1) -o $$@
endef
$(foreach src,$(SOURCES),$(eval $(call CORE_RULE,$(src))))

$(LIB): $(OBJECTS)
	libtool -static -o $@ $(OBJECTS)

$(BUILD)/tests/%: tests/%.cpp $(LIB) | $(BUILD)/tests
	$(CXX) $(TEST_FLAGS) $(INCLUDES) $< $(LIB) $(FRAMEWORKS) -o $@

# The mechanism, in two commands: seal a file, then open it with the same key and with another one.
demo: $(LIB)
	$(CXX) $(TEST_FLAGS) $(INCLUDES) tools/bp-seal-demo/main.cpp $(LIB) $(FRAMEWORKS) -o $(BUILD)/bp-seal-demo

test: $(TEST_BINS)
	@set -e; for t in $(TESTS); do \
		data=$(CURDIR)/$(BUILD)/data/$$t; rm -rf $$data; mkdir -p $$data; \
		arg=$$data; if [ $$t = vectors-test ]; then arg=tests/vectors/v1.json; fi; \
		printf '== %s\n' $$t; \
		BP_SKIP_BENCH=1 ./$(BUILD)/tests/$$t $$arg; \
	done; echo "all $(words $(TESTS)) tests passed"

# The throughput rows: run on a calm Mac, one at a time, for the numbers the format targets.
bench: $(BUILD)/tests/file-test $(BUILD)/tests/opfs-test
	@for t in file-test opfs-test; do \
		data=$(CURDIR)/$(BUILD)/data/bench-$$t; rm -rf $$data; mkdir -p $$data; \
		printf '== %s (measuring)\n' $$t; ./$(BUILD)/tests/$$t $$data; \
	done


clean:
	rm -rf $(BUILD)
