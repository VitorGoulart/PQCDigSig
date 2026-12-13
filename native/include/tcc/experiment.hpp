#pragma once

#include "tcc/crypto/algorithm.hpp"
#include "tcc/payload.hpp"

#include <cstdint>
#include <stdexcept>
#include <vector>

namespace tcc {

struct ExperimentBlock {
    Algorithm algorithm;
    std::size_t payload;
    std::uint32_t first;
    std::uint32_t last;
};

inline std::vector<ExperimentBlock> experiment_blocks(
    std::uint32_t repetitions) {
    if (repetitions == 0)
        throw std::invalid_argument("invalid experiment repetition count");
    std::vector<ExperimentBlock> blocks;
    for (const auto size : {payload_10_kib, payload_100_kib, payload_1_mib})
        for (const auto id : algorithm_test_order)
            blocks.push_back({id, size, 1, repetitions});
    return blocks;
}

inline std::uint64_t experiment_total(const std::vector<ExperimentBlock>& blocks) {
    std::uint64_t total = 0;
    for (const auto& block : blocks)
        total += static_cast<std::uint64_t>(block.last) - block.first + 1;
    return total;
}

}  // namespace tcc
