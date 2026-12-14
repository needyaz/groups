# The repo's checks, as make targets.
.PHONY: analyze test

## dart analyze
analyze:
	dart pub get
	dart analyze

## dart test (needs libsodium)
test:
	dart pub get
	dart test
