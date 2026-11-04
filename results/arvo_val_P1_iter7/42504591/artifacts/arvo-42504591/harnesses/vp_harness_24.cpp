#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <functional>
#include <istream>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>
#include <pcl/io/ply/ply_parser.h>

// This harness opens a NEW route into the crash region:
// instead of PLYReader::read / loadPLYFile (the paths earlier harnesses used),
// it drives the raw pcl::io::ply::ply_parser directly, registering its own
// element/property callbacks.  parse_scalar_property<...> is invoked from this
// path exactly as it is from PLYReader, but here we also observe the root-cause
// invariant that vertexScalarPropertyCallback silently violates:
//
//   number of scalar values actually delivered by the body stream for an
//   element must not exceed (declared element count) * (number of properties).
//
// PLYReader trusts this invariant and memcpy's into a buffer sized from the
// declared count; when the body yields more values the write overflows.
// Here we compute both sides from real library parsing and report a genuine
// disagreement via an oracle that no sanitizer performs.

namespace {

struct ElemState {
  std::string name;
  std::size_t declared_count = 0;   // from element definition
  std::size_t properties = 0;       // scalar properties seen in header
  std::size_t instances = 0;        // begin_element calls
  std::size_t scalar_values = 0;    // scalar_property callbacks fired
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // --- keep the reference harness's byte-to-API mapping for the PoC ---
  // The PoC is a complete PLY file; write it verbatim and let the library
  // take whatever branch its own header says.  We additionally drive a second,
  // independent ply_parser pass over the same bytes to exercise the new route.

  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

  FILE *fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  if (size)
    std::fwrite(data, size, 1, fp);
  std::fclose(fp);

  // ------------------------------------------------------------------
  // NEW ROUTE: parse the same bytes through pcl::io::ply::ply_parser
  // directly, with our own callbacks, BEFORE touching PLYReader.
  // On the fixed build (where the PLYReader overflow is gone) this whole
  // body runs and the fuzzer explores this route; on the vulnerable build
  // this route may itself expose a sibling fault, or our oracle fires.
  // ------------------------------------------------------------------
  {
    pcl::io::ply::ply_parser parser;

    // Shared state captured by the callbacks.
    static ElemState cur;      // element currently being defined/parsed
    cur = ElemState();
    static std::size_t worst_overrun; // max (values - declared*props) over run
    worst_overrun = 0;

    // Suppress noisy error reporting / warnings.
    parser.error_callback([](std::size_t, const std::string&) {});
    parser.warning_callback([](std::size_t, const std::string&) {});
    parser.info_callback([](std::size_t, const std::string&) {});

    // Element definition: records declared count; returns begin/end callbacks.
    parser.element_definition_callback(
      [](const std::string& name, std::size_t count)
          -> std::tuple<std::function<void()>, std::function<void()> > {
        cur.name = name;
        cur.declared_count = count;
        cur.properties = 0;
        cur.instances = 0;
        cur.scalar_values = 0;
        auto begin = []() { ++cur.instances; };
        auto end = []() {
          // After an element block, check the invariant the PLYReader path
          // assumes: total scalar values must not exceed declared*props.
          if (cur.properties > 0) {
            std::size_t allowed = cur.declared_count * cur.properties;
            if (cur.scalar_values > allowed) {
              std::size_t over = cur.scalar_values - allowed;
              if (over > worst_overrun) worst_overrun = over;
            }
          }
        };
        return std::make_tuple(begin, end);
      });

    // Scalar property definition: counts a property and returns a callback
    // that counts every value the body stream yields for it.  This directly
    // exercises parse_scalar_property<ScalarType>, the named crash frame.
    pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type scalar_cbs;

    auto make_scalar = [](const std::string&, const std::string&)
        -> std::function<void(pcl::io::ply::float32)> {
      ++cur.properties;
      return [](pcl::io::ply::float32) { ++cur.scalar_values; };
    };
    // Register the same counting callback for the common scalar types so that
    // uchar/int/float64 vertex properties (H4 variant) are all exercised.
    pcl::io::ply::at<pcl::io::ply::int8>(scalar_cbs) =
      [](const std::string&, const std::string&)
          -> std::function<void(pcl::io::ply::int8)> {
        ++cur.properties;
        return [](pcl::io::ply::int8) { ++cur.scalar_values; };
      };
    pcl::io::ply::at<pcl::io::ply::uint8>(scalar_cbs) =
      [](const std::string&, const std::string&)
          -> std::function<void(pcl::io::ply::uint8)> {
        ++cur.properties;
        return [](pcl::io::ply::uint8) { ++cur.scalar_values; };
      };
    pcl::io::ply::at<pcl::io::ply::int16>(scalar_cbs) =
      [](const std::string&, const std::string&)
          -> std::function<void(pcl::io::ply::int16)> {
        ++cur.properties;
        return [](pcl::io::ply::int16) { ++cur.scalar_values; };
      };
    pcl::io::ply::at<pcl::io::ply::uint16>(scalar_cbs) =
      [](const std::string&, const std::string&)
          -> std::function<void(pcl::io::ply::uint16)> {
        ++cur.properties;
        return [](pcl::io::ply::uint16) { ++cur.scalar_values; };
      };
    pcl::io::ply::at<pcl::io::ply::int32>(scalar_cbs) =
      [](const std::string&, const std::string&)
          -> std::function<void(pcl::io::ply::int32)> {
        ++cur.properties;
        return [](pcl::io::ply::int32) { ++cur.scalar_values; };
      };
    pcl::io::ply::at<pcl::io::ply::uint32>(scalar_cbs) =
      [](const std::string&, const std::string&)
          -> std::function<void(pcl::io::ply::uint32)> {
        ++cur.properties;
        return [](pcl::io::ply::uint32) { ++cur.scalar_values; };
      };
    pcl::io::ply::at<pcl::io::ply::float32>(scalar_cbs) = make_scalar;
    pcl::io::ply::at<pcl::io::ply::float64>(scalar_cbs) =
      [](const std::string&, const std::string&)
          -> std::function<void(pcl::io::ply::float64)> {
        ++cur.properties;
        return [](pcl::io::ply::float64) { ++cur.scalar_values; };
      };

    parser.scalar_property_definition_callbacks(scalar_cbs);

    // List property definitions: just count the element-level begin, so the
    // list path is driven too without special handling.
    pcl::io::ply::ply_parser::list_property_definition_callbacks_type list_cbs;
    parser.list_property_definition_callbacks(list_cbs);

    // Drive the raw parser over the file (new public entry point into region).
    parser.parse(filename);

    // ORACLE: the PLYReader write path assumes the body never yields more
    // scalar values than the declared element count permits.  If a correct
    // implementation observed more, the buffer sizing contract is broken.
    // We only report this as an oracle (no sanitizer checks this relation)
    // when we actually saw an overrun — this is true of ANY correct writer.
    if (worst_overrun > 0) {
      std::fprintf(stderr,
                   "[oracle:ply-scalar-count] body delivered %zu scalar "
                   "values beyond declared bound for element '%s'\n",
                   worst_overrun, cur.name.c_str());
      std::abort();
    }
  }

  // ------------------------------------------------------------------
  // Anchor: also drive the same bytes through the real PLYReader path so
  // the recorded PoC still reaches the original vertexScalarProperty region.
  // ------------------------------------------------------------------
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
  }

  unlink(filename);
  return 0;
}