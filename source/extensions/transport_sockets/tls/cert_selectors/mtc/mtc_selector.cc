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
  ENVOY_LOG(debug, "MTCCertificateSelector constructor called");
}

Ssl::SelectionResult
MTCCertificateSelector::selectTlsContext(const SSL_CLIENT_HELLO& ssl_client_hello,
                                         Ssl::CertificateSelectionCallbackPtr cb) {
  UNREFERENCED_PARAMETER(ssl_client_hello);
  UNREFERENCED_PARAMETER(cb);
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