#include "crypto/adapters.hpp"

#include "tcc/crypto/error.hpp"

#include <string>
#include <utility>

#include <oqs/oqs.h>

namespace tcc {
namespace {

class FalconKeyGeneration final : public PreparedOperation<KeyPair> {
public:
    explicit FalconKeyGeneration(const OQS_SIG* algorithm)
        : algorithm_(algorithm), keys_{Bytes(algorithm->length_public_key),
                                      Bytes(algorithm->length_secret_key)} {}
    void execute() override {
        status_ = OQS_SIG_keypair(algorithm_, keys_.public_key.data(), keys_.private_key.data());
    }
    KeyPair result() override {
        if (status_ != OQS_SUCCESS)
            throw CryptoError(CryptoErrorCode::key_generation_failed, "Falcon key generation failed");
        return std::move(keys_);
    }
private:
    const OQS_SIG* algorithm_;
    KeyPair keys_;
    OQS_STATUS status_ = OQS_ERROR;
};

class FalconSigning final : public PreparedOperation<Bytes> {
public:
    FalconSigning(const OQS_SIG* algorithm, const Bytes& payload, const Bytes& key)
        : algorithm_(algorithm), payload_(payload), key_(key),
          signature_(algorithm->length_signature), size_(signature_.size()) {}
    void execute() override {
        status_ = OQS_SIG_sign(algorithm_, signature_.data(), &size_,
                               payload_.data(), payload_.size(), key_.data());
    }
    Bytes result() override {
        if (status_ != OQS_SUCCESS || size_ > signature_.size())
            throw CryptoError(CryptoErrorCode::signing_failed, "Falcon signing failed");
        signature_.resize(size_);
        return std::move(signature_);
    }
private:
    const OQS_SIG* algorithm_;
    const Bytes& payload_;
    const Bytes& key_;
    Bytes signature_;
    std::size_t size_;
    OQS_STATUS status_ = OQS_ERROR;
};

class FalconVerification final : public PreparedOperation<bool> {
public:
    FalconVerification(const OQS_SIG* algorithm, const Bytes& payload,
                       const Bytes& signature, const Bytes& key, bool valid_size)
        : algorithm_(algorithm), payload_(payload), signature_(signature), key_(key),
          valid_size_(valid_size) {}
    void execute() override {
        if (valid_size_)
            status_ = OQS_SIG_verify(algorithm_, payload_.data(), payload_.size(),
                                     signature_.data(), signature_.size(), key_.data());
    }
    bool result() override { return status_ == OQS_SUCCESS; }
private:
    const OQS_SIG* algorithm_;
    const Bytes& payload_;
    const Bytes& signature_;
    const Bytes& key_;
    bool valid_size_;
    OQS_STATUS status_ = OQS_ERROR;
};

const char* falcon_oqs_name(const Algorithm algorithm) {
    switch (algorithm) {
        case Algorithm::falcon_512:
            return OQS_SIG_alg_falcon_512;
        case Algorithm::falcon_1024:
            return OQS_SIG_alg_falcon_1024;
        default:
            throw CryptoError(
                CryptoErrorCode::unsupported_algorithm,
                "liboqs Falcon adapter does not support the requested algorithm");
    }
}

}  // namespace

void Falcon::Deleter::operator()(OQS_SIG* value) const noexcept {
    OQS_SIG_free(value);
}

Falcon::Falcon(const Algorithm algorithm)
    : algorithm_(algorithm), implementation_(OQS_SIG_new(falcon_oqs_name(algorithm))) {
    if (!implementation_) {
        throw CryptoError(
            CryptoErrorCode::provider_unavailable,
            std::string(falcon_oqs_name(algorithm)) +
                " is not enabled in liboqs");
    }
}

Falcon::~Falcon() = default;

Algorithm Falcon::id() const noexcept {
    return algorithm_;
}

std::size_t Falcon::public_key_size() const noexcept {
    return implementation_->length_public_key;
}

std::size_t Falcon::maximum_signature_size() const noexcept {
    return implementation_->length_signature;
}

std::unique_ptr<PreparedOperation<KeyPair>> Falcon::prepare_key_generation() const {
    return std::make_unique<FalconKeyGeneration>(implementation_.get());
}

std::unique_ptr<PreparedOperation<Bytes>> Falcon::prepare_signature(
    const Bytes& payload, const Bytes& private_key) const {
    if (private_key.size() != implementation_->length_secret_key)
        throw CryptoError(CryptoErrorCode::invalid_key, "invalid Falcon private key length");
    return std::make_unique<FalconSigning>(implementation_.get(), payload, private_key);
}

std::unique_ptr<PreparedOperation<bool>> Falcon::prepare_verification(
    const Bytes& payload, const Bytes& signature, const Bytes& public_key) const {
    if (public_key.size() != implementation_->length_public_key)
        throw CryptoError(CryptoErrorCode::invalid_key, "invalid Falcon public key length");
    return std::make_unique<FalconVerification>(
        implementation_.get(), payload, signature, public_key,
        !signature.empty() && signature.size() <= implementation_->length_signature);
}

}  // namespace tcc
