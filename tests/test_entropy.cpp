#include <catch2/catch_approx.hpp>
#include <catch2/catch_test_macros.hpp>

#include "sentinel/detector/entropy.hpp"

TEST_CASE("Shannon entropy known values", "[entropy]") {
    REQUIRE(sentinel::shannon_entropy("") == 0.0);
    REQUIRE(sentinel::shannon_entropy("a") == 0.0);
    REQUIRE(sentinel::shannon_entropy("aaaa") == 0.0);
    REQUIRE(sentinel::shannon_entropy("0123456789abcdef") == Catch::Approx(4.0).epsilon(1e-9));
    REQUIRE(sentinel::shannon_entropy("ab") == Catch::Approx(1.0).epsilon(1e-9));
    REQUIRE(sentinel::shannon_entropy("aabbccdd") == Catch::Approx(2.0).epsilon(1e-9));
}
