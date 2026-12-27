#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <cstdlib>

#include "sentinel/core/parallel.hpp"

TEST_CASE("OpenMP smoke test", "[openmp]") {
#ifdef _OPENMP
    REQUIRE(par_enabled());
    // Request 4 threads (honoring OMP_NUM_THREADS=4 when set in test preset).
    par_set_dynamic(0);
    std::atomic<int> max_seen{0};
    int team_size = 0;

#pragma omp parallel num_threads(4)
    {
        const int tid = par_thread_id();
        int cur = max_seen.load();
        while (tid + 1 > cur && !max_seen.compare_exchange_weak(cur, tid + 1)) {
        }
#pragma omp single
        {
            team_size = omp_get_num_threads();
        }
    }

    INFO("Observed OpenMP team_size=" << team_size << " max_seen=" << max_seen.load());
    REQUIRE(team_size > 1);
    REQUIRE(max_seen.load() > 1);
#else
    REQUIRE_FALSE(par_enabled());
    REQUIRE(par_max_threads() == 1);
    REQUIRE(par_thread_id() == 0);
#endif
}

TEST_CASE("par_now is monotonic", "[openmp]") {
    const double t0 = par_now();
    volatile int sum = 0;
    for (int i = 0; i < 10000; ++i) sum = sum + i;
    (void)sum;
    const double t1 = par_now();
    REQUIRE(t1 >= t0);
}
