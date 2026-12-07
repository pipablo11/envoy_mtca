#include "source/extensions/transport_sockets/tls/cert_validator/mtc/mtc_validator.h"

#include "envoy/registry/registry.h"

#include "source/common/common/hex.h"
#include "source/common/common/macros.h"
#include "source/common/tls/cert_validator/factory.h"
// for dynamic cast, maybe temp
#include "source/common/tls/connection_info_impl_base.h"

// new
#include "source/common/protobuf/utility.h"

namespace Envoy {
namespace Extensions {
namespace TransportSockets {
namespace Tls {

MTCValidator::MTCValidator(SslStats& stats, Server::Configuration::CommonFactoryContext& context,
                           std::vector<uint8_t> trust_anchors)
    : CertValidator(), Logger::Loggable<Logger::Id::secret>(), trust_anchors_(trust_anchors) {

  ENVOY_LOG(debug, "MTCValidator constructor called");
  ENVOY_LOG(debug, "MTCValidator trust_anchors size: {}", trust_anchors_.size());
  UNREFERENCED_PARAMETER(stats);
  UNREFERENCED_PARAMETER(context);
};

absl::Status MTCValidator::addClientValidationContext(SSL_CTX* context, bool require_client_cert) {
  ENVOY_LOG(debug, "MTCValidator addClientValidationContext called");
  UNREFERENCED_PARAMETER(context);
  UNREFERENCED_PARAMETER(require_client_cert);
  return absl::OkStatus();
};

ValidationResults MTCValidator::doVerifyCertChain(
    STACK_OF(X509)& cert_chain, Ssl::ValidateResultCallbackPtr callback,
    const Network::TransportSocketOptionsConstSharedPtr& transport_socket_options, SSL_CTX& ssl_ctx,
    const ExtraValidationContext& validation_context, bool is_server, absl::string_view host_name) {
  ENVOY_LOG(debug, "MTCValidator doVerifyCertChain called");

  const X509* cert = sk_X509_value(&cert_chain, 0);
  int cert_length = i2d_X509(cert, nullptr);
  ENVOY_LOG(debug, "MTCValidator doVerifyCertChain cert_length: {}", cert_length);

  if (!is_server && validation_context.callbacks != nullptr) {
    auto connection_ssl = validation_context.callbacks->connection().ssl();
    if (connection_ssl) {
      auto ssl_extended_info = dynamic_cast<const ConnectionInfoImplBase*>(connection_ssl.get());
      if (ssl_extended_info) {
        int res = SSL_peer_matched_trust_anchor(ssl_extended_info->ssl());
        ENVOY_LOG(debug, "MTCValidator doVerifyCertChain SSL_peer_matched_trust_anchor called {}",
                  res == 1 ? "matched" : "not matched");
      }
    }
  }

  // UNREFERENCED_PARAMETER(cert_chain);
  UNREFERENCED_PARAMETER(callback);
  UNREFERENCED_PARAMETER(transport_socket_options);
  UNREFERENCED_PARAMETER(ssl_ctx);
  UNREFERENCED_PARAMETER(validation_context);
  UNREFERENCED_PARAMETER(is_server);
  UNREFERENCED_PARAMETER(host_name);

  return ValidationResults{ValidationResults::ValidationStatus::Successful,
                           Envoy::Ssl::ClientValidationStatus::Validated, std::nullopt,
                           std::nullopt};
};

absl::StatusOr<int> MTCValidator::initializeSslContexts(std::vector<SSL_CTX*> ssl_ctx, bool,
                                                        Stats::Scope&) {
  ENVOY_LOG(debug, "MTCValidator initializeSslContexts called");
  UNREFERENCED_PARAMETER(ssl_ctx);
  if (!trust_anchors_.empty()) {
    for (size_t i = 0; i < ssl_ctx.size(); i++) {
      int res = SSL_CTX_set1_requested_trust_anchors(ssl_ctx[i], trust_anchors_.data(),
                                                     trust_anchors_.size());
      ENVOY_LOG(debug,
                "MTCValidator initializeSslContexts set requested trust anchors for SSL_CTX {}", i);
      if (res != 1) {
        ENVOY_LOG(error,
                  "MTCValidator initializeSslContexts failed to set requested trust anchors for "
                  "SSL_CTX {}",
                  i);
        return absl::InternalError("Failed to set requested trust anchors");
      }
    }
  }

  return SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
};

void MTCValidator::updateDigestForSessionId(bssl::ScopedEVP_MD_CTX& md,
                                            uint8_t hash_buffer[EVP_MAX_MD_SIZE],
                                            unsigned hash_length) {
  ENVOY_LOG(debug, "MTCValidator updateDigestForSessionId called");
  UNREFERENCED_PARAMETER(md);
  UNREFERENCED_PARAMETER(hash_buffer);
  UNREFERENCED_PARAMETER(hash_length);
};

std::optional<uint32_t> MTCValidator::daysUntilFirstCertExpires() const {
  ENVOY_LOG(debug, "MTCValidator daysUntilFirstCertExpires called");
  return std::nullopt;
};

std::string MTCValidator::getCaFileName() const {
  ENVOY_LOG(debug, "MTCValidator getCaFileName called");
  return "";
};

std::vector<Envoy::Ssl::CertificateDetailsPtr> MTCValidator::getCaCertInformation() const {
  ENVOY_LOG(debug, "MTCValidator getCaCertInformation called");
  return {};
};

class MTCValidatorFactory : public CertValidatorFactory {
public:
  absl::StatusOr<CertValidatorPtr>
  createCertValidator(const Envoy::Ssl::CertificateValidationContextConfig* config, SslStats& stats,
                      Server::Configuration::CommonFactoryContext& context,
                      Stats::Scope& /*scope*/) override {
    ENVOY_LOG_MISC(debug, "MTCValidatorFactory createCertValidator called");

    const auto& custom_config = config->customValidatorConfig();
    std::vector<uint8_t> data;
    if (custom_config.has_value()) {
      const auto& typed_config = custom_config.value().typed_config();
      auto typed_struct = MessageUtil::anyConvert<Protobuf::Struct>(typed_config);
      auto trust_anchors = typed_struct.fields().find("requested_trust_anchors");
      if (trust_anchors != typed_struct.fields().end()) {
        ENVOY_LOG_MISC(debug, "MTCValidatorFactory requested_trust_anchors: {}",
                       trust_anchors->second.string_value());
        data = Hex::decode(trust_anchors->second.string_value());
        if (data.empty()) {
          ENVOY_LOG_MISC(debug,
                         "MTCValidatorFactory requested_trust_anchors is empty after decoding");
        }

      } else {
        ENVOY_LOG_MISC(debug, "MTCValidatorFactory requested_trust_anchors not found");
      }
    }
    // UNREFERENCED_PARAMETER(custom_config);

    auto validator = std::make_unique<MTCValidator>(stats, context, data);
    return validator;
  }
  std::string name() const override { return "envoy.tls.cert_validator.mtc"; }
};

REGISTER_FACTORY(MTCValidatorFactory, CertValidatorFactory);

} // namespace Tls
} // namespace TransportSockets
} // namespace Extensions
} // namespace Envoy