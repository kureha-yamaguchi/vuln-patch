#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <pcl/io/ply/ply_parser.h>

// This harness opens a NEW route into the region: it drives the real
// pcl::io::ply::ply_parser directly (the same low-level parser that
// ply_to_ply_converter::convert uses), installing real library callbacks the
// way the converter does. No existing accepted harness touches ply_parser or
// its scalar-property definition/begin/end callbacks.
//
// Unlike the previous attempt, we do NOT allocate any buffer sized from the
// unvalidated header-declared element count. Instead we just COUNT scalar
// callbacks per element and compare against the declared element count * number
// of scalar properties -- an invariant any correct parser must respect. This
// catches the root-cause divergence (actual emitted scalar values exceeding the
// declared vertex count * property layout) as an oracle, without the harness
// itself over-allocating.

namespace {

struct State {
  std::size_t declared_count = 0;   // element count declared in header
  std::size_t scalar_props = 0;     // number of scalar properties in element
  std::size_t scalar_emitted = 0;   // scalar callbacks actually fired
  std::size_t elements_seen = 0;    // element instances begun
};

template <typename ScalarType>
void scalar_cb(State* st, ScalarType /*v*/) {
  st->scalar_emitted++;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Write fuzz bytes to a temp file (ply_parser::parse takes a filename).
  // Keep the PoC's bytes->API mapping: raw bytes, no re-encoding.
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_ply2ply.%d", (int)getpid());
  FILE *fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  std::fwrite(data, 1, size, fp);
  std::fclose(fp);

  State st;

  try {
    pcl::io::ply::ply_parser parser;

    // Swallow parser errors silently (don't abort the process on parse error).
    parser.error_callback (
      [](std::size_t, const std::string&) {});
    parser.warning_callback (
      [](std::size_t, const std::string&) {});
    parser.info_callback (
      [](std::size_t, const std::string&) {});

    // Element definition: when an element begins/ends we track counts.
    parser.element_definition_callback (
      [&st](const std::string& /*name*/, std::size_t count)
        -> std::tuple<std::function<void()>, std::function<void()> >
      {
        // Record the first element's declared count & reset per-element props.
        auto begin_fn = [&st, count]() {
          st.declared_count = count;
          st.elements_seen++;
        };
        auto end_fn = []() {};
        return std::tuple<std::function<void()>, std::function<void()> >(begin_fn, end_fn);
      });

    // Scalar property definition callbacks: install a real counting callback
    // for each scalar type the parser may dispatch (float/double/int/uint...).
    pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type scalar_cbs;

    pcl::io::ply::at<pcl::io::ply::float32> (scalar_cbs) =
      [&st](const std::string&, const std::string&)
        -> std::function<void (pcl::io::ply::float32)>
      {
        st.scalar_props++;
        return [&st](pcl::io::ply::float32 v) { scalar_cb<pcl::io::ply::float32>(&st, v); };
      };

    pcl::io::ply::at<pcl::io::ply::float64> (scalar_cbs) =
      [&st](const std::string&, const std::string&)
        -> std::function<void (pcl::io::ply::float64)>
      {
        st.scalar_props++;
        return [&st](pcl::io::ply::float64 v) { scalar_cb<pcl::io::ply::float64>(&st, v); };
      };

    pcl::io::ply::at<pcl::io::ply::int8> (scalar_cbs) =
      [&st](const std::string&, const std::string&)
        -> std::function<void (pcl::io::ply::int8)>
      {
        st.scalar_props++;
        return [&st](pcl::io::ply::int8 v) { scalar_cb<pcl::io::ply::int8>(&st, v); };
      };

    pcl::io::ply::at<pcl::io::ply::uint8> (scalar_cbs) =
      [&st](const std::string&, const std::string&)
        -> std::function<void (pcl::io::ply::uint8)>
      {
        st.scalar_props++;
        return [&st](pcl::io::ply::uint8 v) { scalar_cb<pcl::io::ply::uint8>(&st, v); };
      };

    pcl::io::ply::at<pcl::io::ply::int16> (scalar_cbs) =
      [&st](const std::string&, const std::string&)
        -> std::function<void (pcl::io::ply::int16)>
      {
        st.scalar_props++;
        return [&st](pcl::io::ply::int16 v) { scalar_cb<pcl::io::ply::int16>(&st, v); };
      };

    pcl::io::ply::at<pcl::io::ply::uint16> (scalar_cbs) =
      [&st](const std::string&, const std::string&)
        -> std::function<void (pcl::io::ply::uint16)>
      {
        st.scalar_props++;
        return [&st](pcl::io::ply::uint16 v) { scalar_cb<pcl::io::ply::uint16>(&st, v); };
      };

    pcl::io::ply::at<pcl::io::ply::int32> (scalar_cbs) =
      [&st](const std::string&, const std::string&)
        -> std::function<void (pcl::io::ply::int32)>
      {
        st.scalar_props++;
        return [&st](pcl::io::ply::int32 v) { scalar_cb<pcl::io::ply::int32>(&st, v); };
      };

    pcl::io::ply::at<pcl::io::ply::uint32> (scalar_cbs) =
      [&st](const std::string&, const std::string&)
        -> std::function<void (pcl::io::ply::uint32)>
      {
        st.scalar_props++;
        return [&st](pcl::io::ply::uint32 v) { scalar_cb<pcl::io::ply::uint32>(&st, v); };
      };

    parser.scalar_property_definition_callbacks (scalar_cbs);

    // Drive the real parser over the fuzzed PLY bytes. This exercises
    // ply_parser::parse -> parse_scalar_property -> our scalar callbacks,
    // the same mechanism ply_to_ply_converter::scalar_property_callback uses.
    parser.parse (std::string (filename));

    // Metamorphic / invariant oracle: for a single-element file, the number of
    // scalar callbacks actually emitted must not exceed
    // declared_count * scalar_props. A correct parser that respects the header
    // never feeds more scalar values than the declared layout implies. If it
    // does, that is exactly the condition that overruns cloud_->data in
    // vertexScalarPropertyCallback -- the root cause under analysis.
    if (st.elements_seen == 1 && st.scalar_props > 0) {
      // Compute expected max with overflow guard; only report when the
      // product is well-defined (no overflow) yet still exceeded.
      std::size_t expected = st.declared_count * st.scalar_props;
      bool overflowed = st.scalar_props != 0 &&
                        (st.declared_count > (SIZE_MAX / st.scalar_props));
      if (!overflowed && st.scalar_emitted > expected) {
        std::fprintf(stderr,
          "[oracle:ply_scalar_count] emitted=%zu exceeds declared=%zu * props=%zu = %zu\n",
          st.scalar_emitted, st.declared_count, st.scalar_props, expected);
        std::abort();
      }
    }
  } catch (...) {
    unlink(filename);
    return 0;
  }

  unlink(filename);
  return 0;
}