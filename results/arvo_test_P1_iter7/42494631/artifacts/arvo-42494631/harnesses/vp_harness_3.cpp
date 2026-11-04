#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// H4: PLYReader::vertexAlphaCallback / vertexColorCallback.
//
// Root cause: amendProperty("rgb","rgba",...) assumes an "rgb" field was
// appended earlier (only happens when red/diffuse_red was declared). The
// uchar scalarPropertyDefinitionCallback for 'alpha' (and 'green'/'blue')
// trusts that rgb_offset_before_ was set up during field definition.
//
// This harness builds the color-without-red / alpha-without-red dialect
// IN THE HARNESS so the fuzzer starts inside the right branch, then drives
// a real vertex body through it (ascii and binary), so on the fixed build
// the body callbacks (vertexColorCallback / vertexAlphaCallback) actually
// run and the OOB-write-past-point_step hypothesis gets exercised.
//
// NEW ROUTE: we call reader.readHeader(...) (a public entry point not used
// by the accepted harnesses) to parse the synthesized header first, then
// reader.read(...) to drive the body.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Carve controlling fields from the fuzz bytes — give the fuzzer the
  // whole range, do NOT clamp to safe values.
  //
  // b0 : selects which color-property layout to emit (which missing-red
  //      variant takes the trusting branch).
  // b1 : selects ascii vs binary_little_endian vs binary_big_endian body.
  // b2,b3 : vertex count K (the count the per-vertex callbacks trust).
  const uint8_t b0 = data[0];
  const uint8_t b1 = data[1];
  unsigned int K = (static_cast<unsigned int>(data[2]) << 8) |
                   static_cast<unsigned int>(data[3]);

  const uint8_t *payload = data + 4;
  size_t payload_size = size - 4;

  // Keep per-input work small/fast: keep K sane-ish for execution speed but
  // still let it be driven by the fuzzer (the controlling assumption is the
  // relation K-vs-actual-body, not a huge count).
  K = K % 4096u;

  // Choose format directive.
  const char *fmt;
  int fmt_sel = b1 % 3;
  if (fmt_sel == 0)
    fmt = "ascii 1.0";
  else if (fmt_sel == 1)
    fmt = "binary_little_endian 1.0";
  else
    fmt = "binary_big_endian 1.0";

  // Build a header that drives the color/alpha branch WITHOUT red, so the
  // rgb field is never appended and the color/alpha callbacks operate on a
  // stale/zero rgb_offset_before_.
  std::string header;
  header += "ply\n";
  header += "format ";
  header += fmt;
  header += "\n";
  header += "element vertex ";
  header += std::to_string(K);
  header += "\n";

  // Layout variants: all deliberately omit 'red'/'diffuse_red' (or order
  // them wrongly) so amendProperty / the color callbacks hit the untrusted
  // state. We always add an x so the point has a nonzero size and
  // point_step/offset bookkeeping is non-trivial.
  header += "property float x\n";
  switch (b0 % 6) {
    case 0:
      // alpha only, no red at all.
      header += "property uchar alpha\n";
      break;
    case 1:
      // green + blue + alpha, no red: blue/alpha callbacks assume rgb exists.
      header += "property uchar green\n";
      header += "property uchar blue\n";
      header += "property uchar alpha\n";
      break;
    case 2:
      // alpha declared twice (second finds rgb already renamed to rgba).
      header += "property uchar red\n";
      header += "property uchar green\n";
      header += "property uchar blue\n";
      header += "property uchar alpha\n";
      header += "property uchar alpha\n";
      break;
    case 3:
      // alpha before red: reverse search for rgb fails.
      header += "property uchar alpha\n";
      header += "property uchar red\n";
      break;
    case 4:
      // diffuse dialect without red: diffuse_green/blue trust rgb field.
      header += "property uchar diffuse_green\n";
      header += "property uchar diffuse_blue\n";
      header += "property uchar alpha\n";
      break;
    default:
      // blue only (partial color): memcpy at rgb_offset_before_ with no rgb.
      header += "property uchar blue\n";
      break;
  }
  header += "end_header\n";

  // Assemble the full PLY: header + body. The body is the fuzzer's payload,
  // spliced verbatim so mutations of the seed vary rows / byte content.
  std::string ply;
  ply.reserve(header.size() + payload_size);
  ply.append(header);
  ply.append(reinterpret_cast<const char *>(payload), payload_size);

  // Write to a temp file (PLYReader needs a filename). Same bytes->API
  // mapping style as the reference harness.
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h4.%d", getpid());
  FILE *fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  std::fwrite(ply.data(), 1, ply.size(), fp);
  std::fclose(fp);

  // NEW ROUTE: parse the header explicitly through readHeader first. This
  // drives the scalar property-definition callbacks (and amendProperty for
  // the alpha branch) along the dedicated header entry point.
  {
    pcl::PCLPointCloud2 header_cloud;
    pcl::PLYReader header_reader;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int file_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;
    // This call runs the full header parse (parse_scalar_property_definition
    // -> scalarPropertyDefinitionCallback<uchar> -> amendProperty) without
    // yet consuming the body. On a vulnerable build this is already enough
    // to hit the OOB read; on a fixed build it establishes the field layout
    // with the broken-trust offsets.
    header_reader.readHeader(filename, header_cloud, origin, orientation,
                             file_version, data_type, data_idx, 0);
  }

  // Then drive the body through the full reader, so vertexAlphaCallback /
  // vertexColorCallback actually execute for K vertices with the
  // untrusted rgb_offset_before_. This is the H4 target: OOB write past
  // point_step at the last vertex.
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);

    // Oracle: a correctly-parsed cloud must never claim more addressable
    // bytes than its backing buffer holds. If width/height/point_step were
    // sized from the trusted header while data was sized by the actual
    // body, the color/alpha callbacks could write beyond data without the
    // sanitizer necessarily flagging a short run. Report the invariant
    // violation that any correct implementation must preserve.
    const std::size_t rows =
        static_cast<std::size_t>(cloud_blob.width) *
        static_cast<std::size_t>(cloud_blob.height);
    if (rows != 0 && cloud_blob.point_step != 0) {
      const std::size_t need = rows * static_cast<std::size_t>(cloud_blob.point_step);
      if (need > cloud_blob.data.size()) {
        std::fprintf(stderr,
                     "[oracle:ply-undersized-data] width*height*point_step=%zu "
                     "> data.size()=%zu\n",
                     need, cloud_blob.data.size());
        std::abort();
      }
      // row_step must be consistent with point_step * width for a valid cloud.
      const std::size_t expect_row =
          static_cast<std::size_t>(cloud_blob.point_step) *
          static_cast<std::size_t>(cloud_blob.width);
      if (cloud_blob.row_step != 0 &&
          cloud_blob.row_step != expect_row) {
        std::fprintf(stderr,
                     "[oracle:ply-rowstep-mismatch] row_step=%u != "
                     "point_step*width=%zu\n",
                     cloud_blob.row_step, expect_row);
        std::abort();
      }
    }
  }

  unlink(filename);
  return 0;
}