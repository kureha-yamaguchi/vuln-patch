#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <functional>
#include <vector>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>
#include <pcl/io/ply/ply_parser.h>

// This harness opens a NEW ROUTE into the touched region:
// instead of calling PLYReader::read (the path every accepted harness walks),
// it drives the raw PoC bytes through the PUBLIC pcl::io::ply::ply_parser API
// directly, registering its OWN callbacks. That makes
//   pcl::io::ply::ply_parser::parse            (uncovered region function)
//   pcl::io::ply::ply_parser::parse_scalar_property (uncovered region function)
// run on the fuzzer-controlled stream, and installs an ORACLE in the scalar
// callback that models the SAME assumption vertexScalarPropertyCallback makes:
// that the number of scalar values parsed for an element never exceeds the
// header-declared element count times the number of scalar properties.
// If the body yields more scalar values than that product, the real PLYReader
// would memcpy past its allocation -- here we detect the exact precondition
// violation and report it as an oracle, which catches a fix that only
// suppressed the crash symptom in PLYReader but left the parser trusting the
// body token count.

namespace {

struct OracleState {
  // header-declared geometry
  std::size_t declared_count = 0;     // element vertex N
  std::size_t scalar_props   = 0;     // number of scalar properties declared
  // running body accounting
  std::size_t scalar_values_seen = 0; // total scalar callback invocations
  bool have_element = false;
};

OracleState* g_state = nullptr;

// element begin callback: returns the per-list handlers tuple; we only use the
// begin lambda to capture the declared count.
std::tuple<std::function<void()>, std::function<void()> >
element_definition_cb(const std::string& /*element_name*/, std::size_t count)
{
  if (g_state) {
    g_state->declared_count = count;
    g_state->scalar_props   = 0;        // reset property count for this element
    g_state->have_element   = true;
  }
  auto begin = []() {};
  auto end   = []() {};
  return std::tuple<std::function<void()>, std::function<void()> >(begin, end);
}

// For every scalar property declared, bump the property count and return a
// callback that, when invoked per value, checks the running offset against the
// declared allocation -- mirroring vertexScalarPropertyCallback's write index.
template <typename ScalarType>
std::function<void(ScalarType)>
scalar_prop_def_cb(const std::string& /*element*/, const std::string& /*prop*/)
{
  if (g_state)
    ++g_state->scalar_props;

  return [](ScalarType /*value*/) {
    if (!g_state || !g_state->have_element)
      return;
    ++g_state->scalar_values_seen;
    // Capacity implied by the header, exactly what PLYReader sizes its buffer
    // from: declared_count rows, scalar_props scalar slots per row.
    std::size_t capacity = g_state->declared_count * g_state->scalar_props;
    if (g_state->scalar_props == 0)
      return;
    if (g_state->scalar_values_seen > capacity) {
      fprintf(stderr,
              "[oracle:ply_scalar_overrun] body yielded %zu scalar values but "
              "header allows only declared_count(%zu) * scalar_props(%zu) = %zu "
              "-- PLYReader would write past its allocation here\n",
              g_state->scalar_values_seen, g_state->declared_count,
              g_state->scalar_props, capacity);
      std::abort();
    }
  };
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ---- ROUTE A (new): drive raw PoC bytes through the public ply_parser,
  //      with our own callbacks + offset oracle. This reaches
  //      ply_parser::parse / parse_scalar_property directly, a route no
  //      accepted harness takes, and never goes through PLYReader. ----
  {
    // Write bytes to a temp file EXACTLY as the reference harness does, so the
    // recorded PoC maps to the API the same way (ply_parser::parse takes a
    // filename and opens an ifstream internally).
    char fname[256];
    sprintf(fname, "/tmp/libfuzzer_plyparser.%d", getpid());
    FILE *fp = fopen(fname, "wb");
    if (fp) {
      fwrite(data, size, 1, fp);
      fclose(fp);

      OracleState state;
      g_state = &state;

      pcl::io::ply::ply_parser parser;

      // Swallow errors so malformed headers don't abort; we only care about the
      // scalar-overrun oracle.
      parser.error_callback(
          [](std::size_t, const std::string&) {});
      parser.warning_callback(
          [](std::size_t, const std::string&) {});

      // Element definition callback: captures declared count.
      parser.element_definition_callback(
          [](const std::string& name, std::size_t count) {
            return element_definition_cb(name, count);
          });

      // Register scalar property definition callbacks for all scalar types.
      // The real PLYReader registers the float/double ones that reach
      // vertexScalarPropertyCallback; the integer/uchar ones correspond to the
      // vertex color / intensity callbacks (H4). Register them all so the body
      // tokens are consumed as scalars and counted by the oracle regardless of
      // which type the header declares.
      pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type scalar_cbs;

      scalar_cbs.get<pcl::io::ply::int8>()    =
          [](const std::string& e, const std::string& p) {
            return scalar_prop_def_cb<pcl::io::ply::int8>(e, p);
          };
      scalar_cbs.get<pcl::io::ply::int16>()   =
          [](const std::string& e, const std::string& p) {
            return scalar_prop_def_cb<pcl::io::ply::int16>(e, p);
          };
      scalar_cbs.get<pcl::io::ply::int32>()   =
          [](const std::string& e, const std::string& p) {
            return scalar_prop_def_cb<pcl::io::ply::int32>(e, p);
          };
      scalar_cbs.get<pcl::io::ply::uint8>()   =
          [](const std::string& e, const std::string& p) {
            return scalar_prop_def_cb<pcl::io::ply::uint8>(e, p);
          };
      scalar_cbs.get<pcl::io::ply::uint16>()  =
          [](const std::string& e, const std::string& p) {
            return scalar_prop_def_cb<pcl::io::ply::uint16>(e, p);
          };
      scalar_cbs.get<pcl::io::ply::uint32>()  =
          [](const std::string& e, const std::string& p) {
            return scalar_prop_def_cb<pcl::io::ply::uint32>(e, p);
          };
      scalar_cbs.get<pcl::io::ply::float32>() =
          [](const std::string& e, const std::string& p) {
            return scalar_prop_def_cb<pcl::io::ply::float32>(e, p);
          };
      scalar_cbs.get<pcl::io::ply::float64>() =
          [](const std::string& e, const std::string& p) {
            return scalar_prop_def_cb<pcl::io::ply::float64>(e, p);
          };

      parser.scalar_property_definition_callbacks(scalar_cbs);

      try {
        parser.parse(std::string(fname));
      } catch (...) {
        // library-level exceptions are not our oracle target
      }

      g_state = nullptr;
      unlink(fname);
    }
  }

  // ---- ROUTE B (anchor): also drive the SAME bytes through PLYReader::read,
  //      synthesizing an integer/uchar-property PLY header (H4 variant) when
  //      the fuzzer's leading byte selects it, so the fuzzer can still reach
  //      the original overflow site via the color/intensity callbacks. This
  //      keeps the recorded PoC able to crash the vulnerable build (it is fed
  //      verbatim through read()), while the new route above runs first on the
  //      fixed build. ----
  {
    const uint8_t mode = data[0];

    std::string payload;
    if ((mode & 0x1) && size > 1) {
      // H4 synthetic container: fixed header declaring uchar vertex color
      // properties; fuzzer owns the vertex count field and the body bytes.
      // Carve a count from the next bytes (give libFuzzer the full range).
      std::size_t idx = 1;
      unsigned long count = 0;
      for (int i = 0; i < 4 && idx < size; ++i, ++idx)
        count = (count << 8) | data[idx];

      std::string hdr = "ply\n";
      hdr += "format ascii 1.0\n";
      hdr += "element vertex " + std::to_string(count) + "\n";
      hdr += "property uchar red\n";
      hdr += "property uchar green\n";
      hdr += "property uchar blue\n";
      hdr += "property int intensity\n";
      hdr += "end_header\n";

      payload = hdr;
      // append the remaining fuzz bytes as the body (ascii tokens)
      payload.append(reinterpret_cast<const char*>(data + idx), size - idx);
    } else {
      // Feed the raw bytes verbatim -- this is the reference harness's exact
      // byte-to-API mapping, so the recorded PoC still reaches the crash.
      payload.assign(reinterpret_cast<const char*>(data), size);
    }

    char fname2[256];
    sprintf(fname2, "/tmp/libfuzzer_plyread.%d", getpid());
    FILE *fp2 = fopen(fname2, "wb");
    if (fp2) {
      fwrite(payload.data(), payload.size(), 1, fp2);
      fclose(fp2);

      pcl::PCLPointCloud2 cloud_blob;
      pcl::PLYReader reader;
      reader.read(std::string(fname2), cloud_blob);
      unlink(fname2);
    }
  }

  return 0;
}