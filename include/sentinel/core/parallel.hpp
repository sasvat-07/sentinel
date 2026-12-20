#pragma once

// The ONLY header in Sentinel permitted to include <omp.h>.

#ifdef _OPENMP
#include <omp.h>

inline bool par_enabled() {
    return true;
}
inline int par_max_threads() {
    return omp_get_max_threads();
}
inline int par_thread_id() {
    return omp_get_thread_num();
}
inline double par_now() {
    return omp_get_wtime();
}
inline void par_set_dynamic(int val) {
    omp_set_dynamic(val);
}
inline void par_set_max_active_levels(int levels) {
    omp_set_max_active_levels(levels);
}
#else
#include <chrono>

inline bool par_enabled() {
    return false;
}
inline int par_max_threads() {
    return 1;
}
inline int par_thread_id() {
    return 0;
}
inline double par_now() {
    using Clock = std::chrono::steady_clock;
    return std::chrono::duration<double>(Clock::now().time_since_epoch()).count();
}
inline void par_set_dynamic(int /*val*/) {}
inline void par_set_max_active_levels(int /*levels*/) {}
#endif
