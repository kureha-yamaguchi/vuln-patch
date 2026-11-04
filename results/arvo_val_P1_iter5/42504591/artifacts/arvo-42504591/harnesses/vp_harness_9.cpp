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
#include <unistd.h>

// H4 route: PLYReader::read with a header combining 'element vertex N' with
// later 'obj_info num_cols M' / 'obj_info num_rows R' such that M*R != N, plus
// a body of vertices.  obj_info overwrites cloud_->width/height AFTER the
// vertex element sizing, so the write index can run past the allocation.
//
// New route also exercised FIRST (before the anchored PLYReader::read): we
// drive the SAME container bytes through the public pcl::io::ply::ply_parser
// API directly, installing real callbacks so that parse() ->
// parse_scalar_property<float> fires against the header/body.  That walks
// ply_parser::parse and parse_scalar_property, functions no accepted harness
// reaches, before we fall into the familiar PLYReader::read funnel.

namespace {

// A minimal element/property/scalar callback set so ply_parser::parse exercises
// the scalar property path (parse_scalar_property) without touching PLYReader.
std::tuple<std::function<void()>, std::function<void()>>
elementDefinition (const std::string&, std::size_t, std::size_t)
{
  return std::make_tuple ([] {}, [] {});
}

template <typename T>
std::function<void (T)> scalarDefinition (const std::string&, const std::string&)
{
  return [] (T) { /* no-op: just drive the parse path */ };
}

template <typename T>
std::tuple<std::function<void (pcl::io::ply::uint32)>,
           std::function<void (T)>,
           std::function<void ()>>
listDefinition (const std::string&, const std::string&, const std::string&)
{
  return std::make_tuple ([] (pcl::io::ply::uint32) {},
                          [] (T) {},
                          [] () {});
}

// Register scalar/list callbacks for every type the parser might ask about.
struct Definitions
{
  pcl::io::ply::ply_parser::scalar_property_definition_callbacks_type scalar_cbs;
  pcl::io::ply::ply_parser::list_property_definition_callbacks_type list_cbs;

  Definitions ()
  {
    namespace ply = pcl::io::ply;
    pcl::io::ply::at<ply::int8>   (scalar_cbs) = scalarDefinition<ply::int8>;
    pcl::io::ply::at<ply::int16>  (scalar_cbs) = scalarDefinition<ply::int16>;
    pcl::io::ply::at<ply::int32>  (scalar_cbs) = scalarDefinition<ply::int32>;
    pcl::io::ply::at<ply::uint8>  (scalar_cbs) = scalarDefinition<ply::uint8>;
    pcl::io::ply::at<ply::uint16> (scalar_cbs) = scalarDefinition<ply::uint16>;
    pcl::io::ply::at<ply::uint32> (scalar_cbs) = scalarDefinition<ply::uint32>;
    pcl::io::ply::at<ply::float32>(scalar_cbs) = scalarDefinition<ply::float32>;
    pcl::io::ply::at<ply::float64>(scalar_cbs) = scalarDefinition<ply::float64>;

    pcl::io::ply::at<ply::uint8,  ply::int8>   (list_cbs) = listDefinition<ply::int8>;
    pcl::io::ply::at<ply::uint8,  ply::int16>  (list_cbs) = listDefinition<ply::int16>;
    pcl::io::ply::at<ply::uint8,  ply::int32>  (list_cbs) = listDefinition<ply::int32>;
    pcl::io::ply::at<ply::uint8,  ply::uint8>  (list_cbs) = listDefinition<ply::uint8>;
    pcl::io::ply::at<ply::uint8,  ply::uint16> (list_cbs) = listDefinition<ply::uint16>;
    pcl::io::ply::at<ply::uint8,  ply::uint32> (list_cbs) = listDefinition<ply::uint32>;
    pcl::io::ply::at<ply::uint8,  ply::float32>(list_cbs) = listDefinition<ply::float32>;
    pcl::io::ply::at<ply::uint8,  ply::float64>(list_cbs) = listDefinition<ply::float64>;
    pcl::io::ply::at<ply::uint32, ply::int32>  (list_cbs) = listDefinition<ply::int32>;
  }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ----- carve the controlling fields from the fuzz bytes -----
  // Bytes 0..3 : vertex count N (element vertex N)  -- unclamped
  // Bytes 4..7 : num_cols M (obj_info)              -- unclamped
  // Bytes 8..11: num_rows R (obj_info)              -- unclamped
  // remainder  : the body supplied as property values
  uint32_t N = 0, M = 0, R = 0;
  size_t payload_off = 0;
  if (size >= 12) {
    memcpy(&N, data + 0, 4);
    memcpy(&M, data + 4, 4);
    memcpy(&R, data + 8, 4);
    payload_off = 12;
  } else {
    // Too short to carve fields: fall straight through to the PoC mapping so
    // the recorded seed still reaches the anchored call unchanged.
    N = 512;
    M = 1;
    R = 1;
    payload_off = 0;
  }

  // Build the H4 variant container: 'element vertex N' sized first, then
  // obj_info num_cols/num_rows that overwrite width/height to M*R != N.
  std::string hdr;
  hdr += "ply\n";
  hdr += "format ascii 1.0\n";
  hdr += "obj_info num_cols " + std::to_string(M) + "\n";
  hdr += "obj_info num_rows " + std::to_string(R) + "\n";
  hdr += "element vertex " + std::to_string(N) + "\n";
  hdr += "property float x\n";
  hdr += "property float y\n";
  hdr += "property float z\n";
  hdr += "end_header\n";

  // Body: splice fuzz payload as raw text (vertex values), so the body can
  // deliver more rows than the allocation covers.
  std::string body(reinterpret_cast<const char*>(data) + payload_off,
                   size - payload_off);

  std::string ply_variant = hdr + body;

  // ---- NEW ROUTE: drive the SAME container bytes through the public
  // pcl::io::ply::ply_parser directly (ply_parser::parse ->
  // parse_scalar_property), which no accepted harness calls. ----
  {
    char fn_parser[256];
    sprintf(fn_parser, "/tmp/libfuzzer_parser.%d", getpid());
    FILE *fp = fopen(fn_parser, "wb");
    if (fp) {
      fwrite(ply_variant.data(), 1, ply_variant.size(), fp);
      fclose(fp);

      static Definitions defs;
      pcl::io::ply::ply_parser parser;
      parser.scalar_property_definition_callbacks(defs.scalar_cbs);
      parser.list_property_definition_callbacks(defs.list_cbs);
      // Swallow errors so a malformed header does not escape as a crash of
      // the harness itself.
      parser.error_callback(
          [](std::size_t, const std::string&) {});
      parser.parse(std::string(fn_parser));

      unlink(fn_parser);
    }
  }

  // ---- ANCHOR: the familiar public funnel. For the >=12 case we drive the
  // obj_info variant; for the short case we hand the raw PoC bytes straight
  // through, matching the reference harness's byte-to-API mapping exactly so
  // the recorded seed still reproduces. ----
  {
    char fn[256];
    sprintf(fn, "/tmp/libfuzzer.%d", getpid());
    FILE *fp = fopen(fn, "wb");
    if (fp) {
      if (size >= 12) {
        fwrite(ply_variant.data(), 1, ply_variant.size(), fp);
      } else {
        fwrite(data, 1, size, fp);
      }
      fclose(fp);

      pcl::PCLPointCloud2 cloud_blob;
      pcl::PLYReader reader;
      reader.read(fn, cloud_blob);

      unlink(fn);
    }
  }

  return 0;
}