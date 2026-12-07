#include "source/extensions/transport_sockets/tls/cert_selectors/mtc/mtc_selector.h"

#include "envoy/registry/registry.h"

#include "source/common/common/assert.h"
#include "source/common/tls/context_impl.h"

namespace Envoy {
namespace Extensions {
namespace TransportSockets {
namespace Tls {
namespace CertificateSelectors {
namespace Mtc {

MTCCertificateSelector::MTCCertificateSelector(Ssl::TlsCertificateSelectorContext& selector_ctx)
    : tls_context_(selector_ctx.getTlsContexts()) {

  // The loop goes backwards for now, it is necessary to read landmark before standalone cert
  // In the future the logic to order will be added
  for (size_t i = tls_context_.size(); i > 0; i--) {
    ENVOY_LOG(debug, "Parsing TLS context {} with cert_chain_file_path: {}", i - 1,
              tls_context_[i - 1].cert_chain_file_path_);

    X509* cert = SSL_CTX_get0_certificate(tls_context_[i - 1].ssl_ctx_.get());
    uint8_t* cert_der = nullptr;
    int cert_der_len = i2d_X509(cert, &cert_der);

    CRYPTO_BUFFER* cert_buffer = CRYPTO_BUFFER_new(cert_der, cert_der_len, nullptr);

    SSL_CREDENTIAL* credential = SSL_CREDENTIAL_new_x509();
    SSL_CREDENTIAL_set1_cert_chain(credential, &cert_buffer, 1);

    EVP_PKEY* private_key = SSL_CTX_get0_privatekey(tls_context_[i - 1].ssl_ctx_.get());
    SSL_CREDENTIAL_set1_private_key(credential, private_key);

    BIO* bio = BIO_new_file(tls_context_[i - 1].cert_chain_file_path_.c_str(), "r");

    // Read properties
    uint8_t* cert_properties = nullptr;
    long cert_properties_len = 0;
    int ret = PEM_bytes_read_bio(&cert_properties, &cert_properties_len, nullptr,
                                 "CERTIFICATE PROPERTIES", bio, nullptr, nullptr);

    if (ret != 1) {
      ENVOY_LOG(error, "Failed to read certificate properties from file: {}",
                tls_context_[i - 1].cert_chain_file_path_);
    } else {
      ENVOY_LOG(debug, "certificate properties read ret = {}", ret);
    }
    CRYPTO_BUFFER* cert_properties_buffer =
        CRYPTO_BUFFER_new(cert_properties, cert_properties_len, nullptr);
    ret = SSL_CREDENTIAL_set1_certificate_properties(credential, cert_properties_buffer);
    if (ret < 1) {
      ENVOY_LOG(error, "Failed to set certificate properties for credential ret={}", ret);
    }

    SSL_CREDENTIAL_set_must_match_issuer(credential, true);

    if (SSL_CREDENTIAL_is_complete(credential)) {
      ret = SSL_CTX_add1_credential(tls_context_[0].ssl_ctx_.get(), credential);
      ENVOY_LOG(debug, "SSL credential {}", ret == 1 ? "Added" : "Failed to add");
    }

    bssl::UniquePtr<CRYPTO_BUFFER> pool_ptr(cert_buffer);
    bssl::UniquePtr<CRYPTO_BUFFER> cert_properties_buffer_ptr(cert_properties_buffer);
    bssl::UniquePtr<SSL_CREDENTIAL> credential_ptr(credential);
    bssl::UniquePtr<BIO> bio_ptr(bio);
    OPENSSL_free(cert_der);
    OPENSSL_free(cert_properties);
  }
  /*
  // Get the hashed leaf certiificate and private key from the first TLS context
  ENVOY_LOG(debug, "-- MTCCertificateSelector -- Obtaining leaf certificate and private key from "
                   "the first TLS context");
  X509* leaf = SSL_CTX_get0_certificate(tls_context_[0].ssl_ctx_.get());
  EVP_PKEY* private_key = SSL_CTX_get0_privatekey(tls_context_[0].ssl_ctx_.get());

  // Convert the leaf certificate to DER format
  uint8_t* leaf_cert_ = nullptr;
  i2d_X509(leaf, &leaf_cert_);

  // Create CRYPTO_BUFFER, unmutable byte object that holds the leaf certificate in DER format
  CRYPTO_BUFFER* pool = CRYPTO_BUFFER_new(leaf_cert_, i2d_X509(leaf, nullptr), nullptr);

  // Create SSL_CREDENTIAL object with the leaf certificate and private key
  SSL_CREDENTIAL* credential = SSL_CREDENTIAL_new_x509();
  SSL_CREDENTIAL_set1_cert_chain(credential, &pool, 1);
  SSL_CREDENTIAL_set1_private_key(credential, private_key);

  // Convert cert_chain_file_path_ from std::string to const char* and open the file using
  // BIO_new_file
  BIO* bio = BIO_new_file(tls_context_[0].cert_chain_file_path_.c_str(), "r");

  // Prepare byte buffer to hold certificate properties and long variable to hold the length of the
  // buffer
  uint8_t* cert_properties = nullptr;
  long cert_properties_len = 0;

  // This function reads the certificate properties from the BIO and stores them in cert_properties
  // and cert_properties_len
  PEM_bytes_read_bio(&cert_properties, &cert_properties_len, nullptr, "CERTIFICATE PROPERTIES", bio,
                     nullptr, nullptr);

  // SSL_CREDENTIAL_set1_certificate_properties do not accept uint_t*  so we need to create
  // CRYPTO_BUFFER object
  CRYPTO_BUFFER* cert_properties_buffer =
      CRYPTO_BUFFER_new(cert_properties, cert_properties_len, nullptr);
  SSL_CREDENTIAL_set1_certificate_properties(credential, cert_properties_buffer);

  //  Hace falta en el standalone: el demo solo pone trust_anchor_negotiation en los
  //  landmark-relative - MIRAR MAS EN DETALLE será de como está hecho el cert
  SSL_CREDENTIAL_set_must_match_issuer(credential, true);

  if (!SSL_CREDENTIAL_is_complete(credential)) {
    ENVOY_LOG(error, "Failed to create SSL credential");
    return;
  }

  SSL_CTX_add1_credential(tls_context_[0].ssl_ctx_.get(), credential);
  ENVOY_LOG(debug, "SSL credential added to the first TLS context");
  ENVOY_LOG(debug, "Free credential_ptr");
  bssl::UniquePtr<SSL_CREDENTIAL> credential_ptr(credential);
  ENVOY_LOG(debug, "Free pool_ptr");
  bssl::UniquePtr<CRYPTO_BUFFER> pool_ptr(pool);
  ENVOY_LOG(debug, "Free cert_properties_buffer_ptr");
  bssl::UniquePtr<CRYPTO_BUFFER> cert_properties_buffer_ptr(cert_properties_buffer);
  ENVOY_LOG(debug, "Free bio_ptr");
  bssl::UniquePtr<BIO> bio_ptr(bio);
  */
  // selector_ctx.getTlsContexts();
  ENVOY_LOG(debug, "MTCCertificateSelector constructor called");
}

Ssl::SelectionResult
MTCCertificateSelector::selectTlsContext(const SSL_CLIENT_HELLO& ssl_client_hello,
                                         Ssl::CertificateSelectionCallbackPtr cb) {
  UNREFERENCED_PARAMETER(ssl_client_hello);
  UNREFERENCED_PARAMETER(cb);

  size_t length;
  const uint8_t* data = nullptr;

  int ret = SSL_early_callback_ctx_extension_get(&ssl_client_hello, TLSEXT_TYPE_trust_anchors,
                                                 &data, &length);
  ENVOY_LOG(debug, "TRUST_ANCHORS extension {}", ret == 1 ? "found" : "not found");
  ENVOY_LOG(debug, "MTCSelector selectTlsContext called, trust_anchors length: {}", length);

  // SSL_early_callback_ctx_extension_get(&ssl_client_hello, TLSEXT_TYPE_trust_anchors, nullptr,
  // nullptr);
  return Ssl::SelectionResult{Ssl::SelectionResult::SelectionStatus::Success, &tls_context_[0],
                              false};
}

std::pair<const Ssl::TlsContext&, Ssl::OcspStapleAction>
MTCCertificateSelector::findTlsContext(absl::string_view sni,
                                       const Ssl::CurveNIDVector& client_ecdsa_capabilities,
                                       bool client_ocsp_capable, bool* cert_matched_sni) {
  UNREFERENCED_PARAMETER(sni);
  UNREFERENCED_PARAMETER(client_ecdsa_capabilities);
  UNREFERENCED_PARAMETER(client_ocsp_capable);
  UNREFERENCED_PARAMETER(cert_matched_sni);
  PANIC("Not supported with QUIC");
}

Ssl::TlsCertificateSelectorPtr
MTCCertificateSelectorFactory::create(Ssl::TlsCertificateSelectorContext& selector_ctx) {
  return std::make_unique<MTCCertificateSelector>(selector_ctx);
}

absl::StatusOr<Ssl::TlsCertificateSelectorFactoryPtr>
MTCCertificateSelectorConfigFactory::createTlsCertificateSelectorFactory(
    const Protobuf::Message& config, Server::Configuration::GenericFactoryContext& factory_context,
    const Ssl::ServerContextConfig& tls_context, bool for_quic) {
  UNREFERENCED_PARAMETER(config);
  UNREFERENCED_PARAMETER(factory_context);
  UNREFERENCED_PARAMETER(tls_context);
  UNREFERENCED_PARAMETER(for_quic);
  return std::make_unique<MTCCertificateSelectorFactory>();
}

ProtobufTypes::MessagePtr MTCCertificateSelectorConfigFactory::createEmptyConfigProto() {
  return std::make_unique<Protobuf::Struct>();
}

absl::Status MTCCertificateSelectorFactory::onConfigUpdate() { return absl::OkStatus(); }

REGISTER_FACTORY(MTCCertificateSelectorConfigFactory, Ssl::TlsCertificateSelectorConfigFactory);

} // namespace Mtc
} // namespace CertificateSelectors
} // namespace Tls
} // namespace TransportSockets
} // namespace Extensions
} // namespace Envoy