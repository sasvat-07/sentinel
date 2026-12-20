#include <catch2/catch_test_macros.hpp>

#include "sentinel/core/sha256.hpp"
#include "sentinel/detector/scanner.hpp"

TEST_CASE("SHA-256 matches FIPS 180-4 vectors", "[sha256]") {
    REQUIRE(sentinel::sha256_hex("") ==
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    REQUIRE(sentinel::sha256_hex("abc") ==
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    REQUIRE(sentinel::sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

TEST_CASE("Fingerprint is deterministic and depends on rule, file, and secret", "[sha256]") {
    const auto fp1 = sentinel::compute_fingerprint("r1", "a.py", "sec1");
    const auto fp2 = sentinel::compute_fingerprint("r1", "a.py", "sec1");
    const auto fp3 = sentinel::compute_fingerprint("r1", "b.py", "sec1");
    const auto fp4 = sentinel::compute_fingerprint("r2", "a.py", "sec1");
    REQUIRE(fp1.size() == 64);
    REQUIRE(fp1 == fp2);
    REQUIRE(fp1 != fp3);
    REQUIRE(fp1 != fp4);
}

TEST_CASE("Redaction shows only first 4 characters by default", "[redact]") {
    REQUIRE(sentinel::redact_secret("") == "");
    REQUIRE(sentinel::redact_secret("abc") == "***");
    REQUIRE(sentinel::redact_secret("abcd") == "****");
    REQUIRE(sentinel::redact_secret("ABCDEFGHIJK") == "ABCD****");
}
