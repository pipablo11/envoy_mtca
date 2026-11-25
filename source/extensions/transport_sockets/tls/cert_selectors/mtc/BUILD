load(
    "//bazel:envoy_build_system.bzl",
    "envoy_cc_extension",
    "envoy_extension_package",
)

licenses(["notice"])  # Apache 2

envoy_extension_package()

envoy_cc_extension(
    name = "config",
    srcs = ["mtc_selector.cc"],
    hdrs = ["mtc_selector.h"],
    external_deps = ["ssl"],
    deps = [
        "//envoy/ssl:handshaker_interface",
        "//source/common/common:minimal_logger_lib",
        "//source/common/common:assert_lib",
        "//envoy/registry:registry",
        "//source/common/tls:context_lib",
    ],
)