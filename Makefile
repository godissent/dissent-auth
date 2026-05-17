# Reproducible build of the dissent-auth SGX enclave. The flags here
# exactly match the production GitLab CI build job that produces the
# binary running at auth.anonpop.com, so a clean rebuild on the same
# EGo version (currently 1.8.1) yields a byte-identical MRENCLAVE
# measurement.

EGO_VERSION  := 1.8.1
ENCLAVE      := dissent-auth
BUILD_DIR    := build
GOFLAGS      := -tags ego -trimpath -buildvcs=false -ldflags=-s -w -buildid=

# A throwaway signing key used only because `ego sign` needs one to
# produce a SIGSTRUCT. MRENCLAVE does not include MRSIGNER, so the
# signing key has zero effect on the measurement we care about. The
# real production key lives offline at VP.net LLC and is never
# published.
SIGNING_KEY := private.pem

.PHONY: all clean check

all: $(ENCLAVE)

# Build the Go binary with deterministic flags, sign it with the
# throwaway key, extract MRENCLAVE, compare to the checked-in expected
# value, and print whether the measurements agree.
$(ENCLAVE):
	@echo ">>> $@"
	@mkdir -p $(BUILD_DIR)
	@if [ ! -f $(SIGNING_KEY) ]; then \
		echo "Generating throwaway signing key (only affects MRSIGNER, not MRENCLAVE)..." ; \
		openssl genrsa -out $(SIGNING_KEY) -3 3072 ; \
	fi
	CGO_ENABLED=1 ego-go build -tags ego -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o $(BUILD_DIR)/$@ ./cmd/$@
	cp enclave/$@.json $(BUILD_DIR)/$@.json
	cp $(SIGNING_KEY) $(BUILD_DIR)/private.pem
	cd $(BUILD_DIR) && ego sign $@.json
	@MRE=$$(ego uniqueid $(BUILD_DIR)/$@) ; \
	  EXPECTED=$$(tr -d '[:space:]' < enclave/mrenclaves/$@.mrenclave) ; \
	  if [ "$$MRE" = "$$EXPECTED" ]; then \
	    echo "    $@: MRENCLAVE OK ($$MRE)" ; \
	  else \
	    echo "    $@: MRENCLAVE MISMATCH" ; \
	    echo "      expected: $$EXPECTED" ; \
	    echo "      built:    $$MRE" ; \
	    exit 1 ; \
	  fi

# Verify the checked-in MRENCLAVE value matches the freshly-rebuilt one.
check: all
	@echo "MRENCLAVE measurement matches expected value."

clean:
	rm -rf $(BUILD_DIR) $(SIGNING_KEY)
