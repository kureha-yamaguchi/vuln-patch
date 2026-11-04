#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <pcl/io/ply/ply_parser.h>

// ---------------------------------------------------------------------------
// H5: drive the raw bytes straight through pcl::io::ply::ply_parser::parse,
// a public entry point that no accepted harness reaches. We install our own
// element/property callbacks so we can (a) exercise parse_scalar_property for
// multiple scalar types along a path that does NOT go through PLYReader's
// vertexScalarPropertyCallback, and (b) run an oracle: the parser must never
// feed more scalar values for an element instance than the declared element
// count times the number of declared scalar properties.
// ---------------------------------------------------------------------------

namespace {

// Per-run counters reset on every input.
struct State {
  std::size_t declared_elements = 0;  // from begin_element_callback use
  std::size_t element_count = 0;      // declared instance count of current element
  std::size_t scalar_props = 0;       // scalar properties declared for current element
  std::size_t scalar_emitted = 0;     // scalar callback invocations observed
};

State g_state;

template <typename T>
void on_scalar(T /*value*/) {
  g_state.scalar_emitted++;
  // Oracle: a correct parser cannot emit more scalar property values for an
  // element than (instance_count * number_of_scalar_properties). A violation
  // here is exactly the root-cause divergence that oversizes/overflows the
  // consumer's data buffer in vertexScalarPropertyCallback.
  if (g_state.scalar_props > 0 && g_state.element_count > 0) {
    const std::size_t max_vals = g_state.element_count * g_state.scalar_props;
    if (g_state.scalar_emitted > max_vals) {
      fprintf(stderr,
              "[oracle:ply_scalar_overflow] emitted=%zu exceeds declared "
              "count*props=%zu (count=%zu props=%zu)\n",
              g_state.scalar_emitted, max_vals, g_state.element_count,
              g_state.scalar_props);
      std::abort();
    }
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ------------------------------------------------------------------
  // ANCHOR: keep the reference harness's byte-to-API mapping. The PoC is a
  // full PLY file written verbatim to a temp file and handed to the reader.
  // We first drive those exact bytes through the lower-level ply_parser::parse
  // (the new route), then through PLYReader::read (the anchor) so the recorded
  // PoC still reaches the original site on the vulnerable build.
  // ------------------------------------------------------------------
  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", (int)getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  if (size)
    fwrite(data, size, 1, fp);
  fclose(fp);

  // ---- NEW ROUTE: pcl::io::ply::ply_parser::parse ----
  {
    g_state = State();

    try {
      pcl::io::ply::ply_parser parser;

      // Element callbacks: capture declared instance count and reset per-element
      // scalar accounting.
      parser.element_definition_callbacks(
          [](const std::string& /*element_name*/, std::size_t count)
              -> std::tuple<std::function<void()>, std::function<void()>> {
            g_state.declared_elements++;
            auto begin = [count]() {
              g_state.element_count = count;
              g_state.scalar_props = 0;
              g_state.scalar_emitted = 0;
            };
            auto end = []() {};
            return std::tuple<std::function<void()>, std::function<void()>>(
                begin, end);
          });

      // Scalar property callbacks: one per supported type, each counting a
      // declared scalar property and installing our counting value callback.
      pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type
          scalar_cbs;

      pcl::io::ply::ply_parser::at<pcl::io::ply::float32>(scalar_cbs) =
          [](const std::string&, const std::string&)
              -> std::function<void(pcl::io::ply::float32)> {
            g_state.scalar_props++;
            return &on_scalar<pcl::io::ply::float32>;
          };
      pcl::io::ply::ply_parser::at<pcl::io::ply::float64>(scalar_cbs) =
          [](const std::string&, const std::string&)
              -> std::function<void(pcl::io::ply::float64)> {
            g_state.scalar_props++;
            return &on_scalar<pcl::io::ply::float64>;
          };
      pcl::io::ply::ply_parser::at<pcl::io::ply::int8>(scalar_cbs) =
          [](const std::string&, const std::string&)
              -> std::function<void(pcl::io::ply::int8)> {
            g_state.scalar_props++;
            return &on_scalar<pcl::io::ply::int8>;
          };
      pcl::io::ply::ply_parser::at<pcl::io::ply::uint8>(scalar_cbs) =
          [](const std::string&, const std::string&)
              -> std::function<void(pcl::io::ply::uint8)> {
            g_state.scalar_props++;
            return &on_scalar<pcl::io::ply::uint8>;
          };
      pcl::io::ply::ply_parser::at<pcl::io::ply::int16>(scalar_cbs) =
          [](const std::string&, const std::string&)
              -> std::function<void(pcl::io::ply::int16)> {
            g_state.scalar_props++;
            return &on_scalar<pcl::io::ply::int16>;
          };
      pcl::io::ply::ply_parser::at<pcl::io::ply::uint16>(scalar_cbs) =
          [](const std::string&, const std::string&)
              -> std::function<void(pcl::io::ply::uint16)> {
            g_state.scalar_props++;
            return &on_scalar<pcl::io::ply::uint16>;
          };
      pcl::io::ply::ply_parser::at<pcl::io::ply::int32>(scalar_cbs) =
          [](const std::string&, const std::string&)
              -> std::function<void(pcl::io::ply::int32)> {
            g_state.scalar_props++;
            return &on_scalar<pcl::io::ply::int32>;
          };
      pcl::io::ply::ply_parser::at<pcl::io::ply::uint32>(scalar_cbs) =
          [](const std::string&, const std::string&)
              -> std::function<void(pcl::io::ply::uint32)> {
            g_state.scalar_props++;
            return &on_scalar<pcl::io::ply::uint32>;
          };

      parser.scalar_property_definition_callbacks(scalar_cbs);

      // Swallow parse diagnostics so we don't fault on malformed PoCs.
      parser.error_callback(
          [](std::size_t, const std::string&) {});
      parser.warning_callback(
          [](std::size_t, const std::string&) {});
      parser.info_callback(
          [](std::size_t, const std::string&) {});

      // Drive the exact PoC bytes (via the file) through the low-level parser.
      parser.parse(std::string(filename));
    } catch (...) {
      // Exceptions must not escape the harness.
    }
  }

  // ---- ANCHOR: original public entry point, same mapping as the reference. ----
  try {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
  } catch (...) {
    // Swallow: an escaping exception is a harness fault, not a finding.
  }

  unlink(filename);
  return 0;
}