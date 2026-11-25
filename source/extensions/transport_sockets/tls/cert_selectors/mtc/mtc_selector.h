#pragma once

#include "envoy/ssl/handshaker.h"

#include "source/common/common/logger.h"

namespace Envoy {
namespace Extensions {
namespace TransportSockets {
namespace Tls {
namespace CertificateSelectors {
namespace Mtc {

/**
 * An asynchronous certificate selector is created for each TLS socket on each worker.
 */
class MTCCertificateSelector : protected Logger::Loggable<Logger::Id::connection>,
                               public Ssl::TlsCertificateSelector {
public:
  MTCCertificateSelector(Ssl::TlsCertificateSelectorContext& selector_ctx);
  ~MTCCertificateSelector() override = default;

  bool providesCertificates() const override { return false; }

  Ssl::SelectionResult selectTlsContext(const SSL_CLIENT_HELLO& ssl_client_hello,
                                        Ssl::CertificateSelectionCallbackPtr cb) override;

  std::pair<const Ssl::TlsContext&, Ssl::OcspStapleAction>
  findTlsContext(absl::string_view sni, const Ssl::CurveNIDVector& client_ecdsa_capabilities,
                 bool client_ocsp_capable, bool* cert_matched_sni) override;

private:
  const std::vector<Ssl::TlsContext>& tls_context_;
};

class MTCCertificateSelectorFactory : public Ssl::TlsCertificateSelectorFactory {
public:
  MTCCertificateSelectorFactory() = default;
  ~MTCCertificateSelectorFactory() override = default;

  Ssl::TlsCertificateSelectorPtr create(Ssl::TlsCertificateSelectorContext& selector_ctx) override;

  absl::Status onConfigUpdate() override;
};

class MTCCertificateSelectorConfigFactory : public Ssl::TlsCertificateSelectorConfigFactory {
public:
  absl::StatusOr<Ssl::TlsCertificateSelectorFactoryPtr>
  createTlsCertificateSelectorFactory(const Protobuf::Message& config,
                                      Server::Configuration::GenericFactoryContext& factory_context,
                                      const Ssl::ServerContextConfig& tls_context,
                                      bool for_quic) override;

  std::string name() const override { return "envoy.tls.certificate_selectors.mtc"; }
  ProtobufTypes::MessagePtr createEmptyConfigProto() override;
  std::string category() const override { return "envoy.tls.certificate_selectors"; }
};

} // namespace Mtc
} // namespace CertificateSelectors
} // namespace Tls
} // namespace TransportSockets
} // namespace Extensions
} // namespace Envoy