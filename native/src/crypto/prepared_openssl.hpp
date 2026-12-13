#pragma once

#include "crypto/openssl_helpers.hpp"
#include "tcc/crypto/signature_algorithm.hpp"

#include <functional>
#include <utility>

namespace tcc::openssl_detail {

// Context configuration, key import and output storage are ready before execute().
class PreparedKeyGeneration final : public PreparedOperation<KeyPair> {
public:
    PreparedKeyGeneration(EvpPkeyContext context,
                          std::function<KeyPair(EVP_PKEY*)> exporter)
        : context_(std::move(context)), exporter_(std::move(exporter)) {}

    void execute() override {
        status_ = EVP_PKEY_generate(context_.get(), &generated_);
    }
    KeyPair result() override {
        if (status_ != 1)
            throw_openssl_error(CryptoErrorCode::key_generation_failed,
                                "failed to generate key pair");
        return exporter_(generated_);
    }
    ~PreparedKeyGeneration() override { EVP_PKEY_free(generated_); }

private:
    EvpPkeyContext context_;
    std::function<KeyPair(EVP_PKEY*)> exporter_;
    EVP_PKEY* generated_ = nullptr;
    int status_ = 0;
};

class PreparedSigning final : public PreparedOperation<Bytes> {
public:
    PreparedSigning(EvpPkey key, EvpMessageDigestContext context,
                    const Bytes& payload, std::size_t size, bool streaming = false)
        : key_(std::move(key)), context_(std::move(context)), payload_(payload),
          signature_(size), size_(size), streaming_(streaming) {}

    void execute() override {
        if (streaming_) {
            status_ = EVP_DigestSignUpdate(context_.get(), payload_.data(), payload_.size());
            if (status_ == 1)
                status_ = EVP_DigestSignFinal(context_.get(), signature_.data(), &size_);
        } else {
            status_ = EVP_DigestSign(context_.get(), signature_.data(), &size_,
                                     payload_.data(), payload_.size());
        }
    }
    Bytes result() override {
        if (status_ != 1 || size_ != signature_.size())
            throw_openssl_error(CryptoErrorCode::signing_failed,
                                "failed to create signature");
        return std::move(signature_);
    }

private:
    EvpPkey key_;
    EvpMessageDigestContext context_;
    const Bytes& payload_;
    Bytes signature_;
    std::size_t size_;
    bool streaming_;
    int status_ = 0;
};

class PreparedVerification final : public PreparedOperation<bool> {
public:
    PreparedVerification(EvpPkey key, EvpMessageDigestContext context,
                         const Bytes& payload, const Bytes& signature,
                         bool streaming = false)
        : key_(std::move(key)), context_(std::move(context)), payload_(payload),
          signature_(signature), streaming_(streaming) {}

    void execute() override {
        if (streaming_) {
            status_ = EVP_DigestVerifyUpdate(context_.get(), payload_.data(), payload_.size());
            if (status_ == 1)
                status_ = EVP_DigestVerifyFinal(context_.get(), signature_.data(), signature_.size());
            else
                status_ = -1;
        } else {
            status_ = EVP_DigestVerify(context_.get(), signature_.data(), signature_.size(),
                                       payload_.data(), payload_.size());
        }
    }
    bool result() override {
        if (status_ == 1) return true;
        if (status_ == 0) {
            clear_error_queue();
            return false;
        }
        throw_openssl_error(CryptoErrorCode::verification_failed,
                            "signature verification failed internally");
    }

private:
    EvpPkey key_;
    EvpMessageDigestContext context_;
    const Bytes& payload_;
    const Bytes& signature_;
    bool streaming_;
    int status_ = -1;
};

class RejectedVerification final : public PreparedOperation<bool> {
public:
    void execute() override {}
    bool result() override { return false; }
};

}  // namespace tcc::openssl_detail
