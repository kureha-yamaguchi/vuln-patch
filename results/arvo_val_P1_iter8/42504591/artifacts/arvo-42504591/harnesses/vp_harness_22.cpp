#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>
#include <pcl/io/ply/ply_parser.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <functional>
#include <unistd.h>

// This harness opens a NEW route into the region: instead of going through
// pcl::PLYReader::read (the reference harness route), it drives the lower-level
// pcl::io::ply::ply_parser directly and installs its own scalar-property
// callbacks the same way the ply_to_ply_converter (H6) does. This exercises
// pcl::io::ply::ply_parser::parse and parse_scalar_property for every scalar
// type (float / double / int / uint ...), reaching the sibling consumer
// mechanism named in H6 without reimplementing any library parsing.
//
// The consumer here is SAFE: it only counts callback invocations and never
// allocates memory sized from the untrusted header count, so any crash seen is
// a genuine library defect, not a harness OOM.

namespace {

// Global per-input bookkeeping, reset each call.
struct State {
  unsigned long scalar_values = 0;
};

State g_state;

template <typename ScalarType>
std::function<void (ScalarType)>
make_scalar_callback (const std::string&, const std::string&)
{
  // Mirror ply_to_ply_converter::scalar_property_callback: a plain consumer
  // that just observes the parsed scalar value. No allocation, no indexing.
  return [] (ScalarType value) {
    (void) value;
    g_state.scalar_values++;
  };
}

template <typename ScalarType>
void
scalar_definition (const std::string& element_name,
                   const std::string& property_name,
                   std::function<void (ScalarType)>& cb)
{
  cb = make_scalar_callback<ScalarType> (element_name, property_name);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Write the fuzz bytes to a file EXACTLY as the reference harness does, so
  // the recorded PoC maps to the API identically (no prefix, no re-encoding).
  char filename[256];
  sprintf(filename, "/tmp/libfuzzer_ply2.%d", (int)getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  if (size)
    fwrite(data, size, 1, fp);
  fclose(fp);

  g_state = State();

  try {
    pcl::io::ply::ply_parser parser;

    // Silence/absorb parser diagnostics.
    parser.info_callback ([](std::size_t, const std::string&) {});
    parser.warning_callback ([](std::size_t, const std::string&) {});
    parser.error_callback ([](std::size_t, const std::string&) {});

    // Install scalar property definition callbacks for every scalar type.
    // This drives parse_scalar_property<T> (H1/H2/H3 siblings) through the
    // converter-style callback mechanism (H6).
    pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type scalar_cbs;

    pcl::io::ply::at<pcl::io::ply::int8>(scalar_cbs) =
      [](const std::string& e, const std::string& p) {
        std::function<void(pcl::io::ply::int8)> cb;
        scalar_definition<pcl::io::ply::int8>(e, p, cb);
        return cb;
      };
    pcl::io::ply::at<pcl::io::ply::int16>(scalar_cbs) =
      [](const std::string& e, const std::string& p) {
        std::function<void(pcl::io::ply::int16)> cb;
        scalar_definition<pcl::io::ply::int16>(e, p, cb);
        return cb;
      };
    pcl::io::ply::at<pcl::io::ply::int32>(scalar_cbs) =
      [](const std::string& e, const std::string& p) {
        std::function<void(pcl::io::ply::int32)> cb;
        scalar_definition<pcl::io::ply::int32>(e, p, cb);
        return cb;
      };
    pcl::io::ply::at<pcl::io::ply::uint8>(scalar_cbs) =
      [](const std::string& e, const std::string& p) {
        std::function<void(pcl::io::ply::uint8)> cb;
        scalar_definition<pcl::io::ply::uint8>(e, p, cb);
        return cb;
      };
    pcl::io::ply::at<pcl::io::ply::uint16>(scalar_cbs) =
      [](const std::string& e, const std::string& p) {
        std::function<void(pcl::io::ply::uint16)> cb;
        scalar_definition<pcl::io::ply::uint16>(e, p, cb);
        return cb;
      };
    pcl::io::ply::at<pcl::io::ply::uint32>(scalar_cbs) =
      [](const std::string& e, const std::string& p) {
        std::function<void(pcl::io::ply::uint32)> cb;
        scalar_definition<pcl::io::ply::uint32>(e, p, cb);
        return cb;
      };
    pcl::io::ply::at<pcl::io::ply::float32>(scalar_cbs) =
      [](const std::string& e, const std::string& p) {
        std::function<void(pcl::io::ply::float32)> cb;
        scalar_definition<pcl::io::ply::float32>(e, p, cb);
        return cb;
      };
    pcl::io::ply::at<pcl::io::ply::float64>(scalar_cbs) =
      [](const std::string& e, const std::string& p) {
        std::function<void(pcl::io::ply::float64)> cb;
        scalar_definition<pcl::io::ply::float64>(e, p, cb);
        return cb;
      };

    parser.scalar_property_definition_callbacks (scalar_cbs);

    // Drive the lower-level parser over the PoC bytes. This runs
    // ply_parser::parse -> parse_scalar_property<T> -> our converter-style
    // scalar callbacks for every declared vertex element value.
    parser.parse (filename);
  } catch (...) {
    unlink(filename);
    return 0;
  }

  unlink(filename);
  return 0;
}