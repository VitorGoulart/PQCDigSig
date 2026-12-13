#pragma once

#include "tcc/crypto/algorithm.hpp"
#include "tcc/crypto/key_pair.hpp"

#include <cstddef>
#include <memory>
#include <string_view>

namespace tcc {

// Single-use operation. Inputs and the owning algorithm must outlive it.
// Preparation precedes execute(); result extraction follows the timing boundary.
template <typename Value>
class PreparedOperation {
public:
    virtual ~PreparedOperation() = default;
    virtual void execute() = 0;
    [[nodiscard]] virtual Value result() = 0;
};

class SignatureAlgorithm {
public:
    virtual ~SignatureAlgorithm() = default;

    [[nodiscard]] virtual Algorithm id() const noexcept = 0;
    [[nodiscard]] virtual std::size_t public_key_size() const noexcept = 0;
    [[nodiscard]] virtual std::size_t maximum_signature_size() const noexcept =
        0;

    [[nodiscard]] std::string_view name() const noexcept {
        return algorithm_name(id());
    }

    [[nodiscard]] CryptoProvider provider() const {
        return algorithm_provider(id());
    }

    [[nodiscard]] virtual std::unique_ptr<PreparedOperation<KeyPair>>
    prepare_key_generation() const = 0;
    [[nodiscard]] virtual std::unique_ptr<PreparedOperation<Bytes>>
    prepare_signature(const Bytes& payload, const Bytes& private_key) const = 0;
    [[nodiscard]] virtual std::unique_ptr<PreparedOperation<bool>>
    prepare_verification(const Bytes& payload, const Bytes& signature,
                         const Bytes& public_key) const = 0;

    [[nodiscard]] virtual KeyPair generate_key_pair() const {
        auto operation = prepare_key_generation();
        operation->execute();
        return operation->result();
    }
    [[nodiscard]] virtual Bytes sign(
        const Bytes& payload, const Bytes& private_key) const {
        auto operation = prepare_signature(payload, private_key);
        operation->execute();
        return operation->result();
    }
    [[nodiscard]] virtual bool verify(
        const Bytes& payload, const Bytes& signature, const Bytes& public_key) const {
        auto operation = prepare_verification(payload, signature, public_key);
        operation->execute();
        return operation->result();
    }
};

}  // namespace tcc
