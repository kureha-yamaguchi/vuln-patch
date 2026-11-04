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

// Write a buffer to a temp file and return its path (static storage).
static const char *write_temp(const uint8_t *buf, size_t len) {
  static char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/plyh4.%d", getpid());
  FILE *fp = fopen(filename, "wb");
  if (!fp) return nullptr;
  if (len) fwrite(buf, 1, len, fp);
  fclose(fp);
  return filename;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Carve controlling fields explicitly from the fuzz bytes and give the
  // fuzzer the whole range (no clamping to "safe" values).
  //  - K   : declared vertex count (element vertex K)   -- byte 0
  //  - mode: ascii / binary_little_endian / binary_big_endian -- byte 1
  //  - decl: which color/alpha properties to declare    -- byte 2
  //  - extra: whether to add a float x field            -- byte 3
  uint8_t Kbyte  = data[0];
  uint8_t mode   = data[1] % 3;
  uint8_t decl   = data[2];
  uint8_t extra  = data[3];

  const uint8_t *payload = data + 4;
  size_t payload_len = size - 4;

  // Full range for K (do NOT clamp): the point of H4 is that vertex_count_>0
  // drives the alpha data callback which writes at rgb_offset_before_ even
  // when amendProperty failed to set up the rgb field.
  unsigned int K = Kbyte;

  const char *format;
  switch (mode) {
    case 0:  format = "ascii"; break;
    case 1:  format = "binary_little_endian"; break;
    default: format = "binary_big_endian"; break;
  }

  // Build the header in-harness so the library starts inside the vertex /
  // color-alpha dialect. Deliberately declare alpha without red (or extra
  // alpha copies) so amendProperty("rgb","rgba",...) sees no rgb field.
  std::string header;
  header += "ply\n";
  header += "format ";
  header += format;
  header += " 1.0\n";
  header += "element vertex ";
  header += std::to_string(K);
  header += "\n";

  // Optionally give the vertex an x field so a real point_step exists; the
  // alpha write at rgb_offset_before_ can then overrun relative to it.
  if (extra & 1)
    header += "property float x\n";

  // decl bits pick which color properties appear, in which order:
  //  bit0: green    bit1: blue    bit2: alpha    bit3: diffuse_red
  //  bit4: second alpha (duplicate)  bit5: intensity
  // Note: red / diffuse_red may be absent entirely -> no rgb field.
  if (decl & 0x08) header += "property uchar diffuse_red\n";
  if (decl & 0x01) header += "property uchar green\n";
  if (decl & 0x02) header += "property uchar blue\n";
  if (decl & 0x20) header += "property uchar intensity\n";
  if (decl & 0x04) header += "property uchar alpha\n";
  if (decl & 0x10) header += "property uchar alpha\n";

  header += "end_header\n";

  // Compose header + fuzzer-owned body. The body (payload) feeds the
  // per-vertex data callbacks (ascii rows or binary records).
  std::string buf1;
  buf1.reserve(header.size() + payload_len);
  buf1.append(header);
  buf1.append(reinterpret_cast<const char *>(payload), payload_len);

  const char *fname = write_temp(
      reinterpret_cast<const uint8_t *>(buf1.data()), buf1.size());
  if (!fname)
    return 0;

  // ---- Route 1: readHeader() directly (public entry not in accepted set) ----
  // This drives parse_scalar_property_definition<uchar> and amendProperty
  // via the header, then stops before the body. It exercises the header
  // side of the color/alpha setup independently of the body callbacks.
  int field_count_a = -1;
  {
    pcl::PCLPointCloud2 cloud_h;
    pcl::PLYReader reader_h;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int file_version = 0, data_type = 0;
    unsigned int data_idx = 0;
    int res = reader_h.readHeader(fname, cloud_h, origin, orientation,
                                  file_version, data_type, data_idx, 0);
    if (res >= 0)
      field_count_a = static_cast<int>(cloud_h.fields.size());
  }

  // ---- Route 2: read() into PCLPointCloud2 (full body callbacks: H4) ----
  // Drives vertexAlphaCallback / vertexColorCallback over the non-empty body.
  int field_count_b = -1;
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    int res = reader.read(fname, cloud_blob);
    if (res >= 0)
      field_count_b = static_cast<int>(cloud_blob.fields.size());
  }

  // ---- Metamorphic oracle ----
  // readHeader parses exactly the header portion; read parses header+body.
  // For a correct implementation, the set of declared fields must be
  // identical between the two (the body cannot add or remove fields).
  // A disagreement means the body phase mutated field metadata (e.g. a
  // soft-failed amendProperty or a stale-offset callback corrupting the
  // field vector) -- a wrong-state bug no sanitizer would flag on its own.
  if (field_count_a >= 0 && field_count_b >= 0 &&
      field_count_a != field_count_b) {
    fprintf(stderr,
            "[oracle:header_vs_body_fields] readHeader=%d read=%d\n",
            field_count_a, field_count_b);
    std::abort();
  }

  // ---- Route 3: PolygonMesh entry point (loadPLYFile mesh overload) ----
  // Another public path into the same parse()/amendProperty region that the
  // accepted set's point-cloud read does not cover for meshes.
  {
    pcl::PolygonMesh mesh;
    pcl::io::loadPLYFile(std::string(fname), mesh);
  }

  unlink(fname);
  return 0;
}