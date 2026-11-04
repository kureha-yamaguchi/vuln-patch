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

// H8: pcl::PLYReader::elementDefinitionCallback via a binary_big_endian body.
// Build a well-formed PLY header in the harness that selects the big-endian
// dialect and declares 'element vertex N' with a count that we carve from the
// fuzz bytes WITHOUT clamping, then append a raw body of attacker-controlled
// length.  The vertex count sizes cloud_->data, while the per-property
// callbacks trust (count, point_step, offset) when writing the body, so an
// N larger than the body (or vice versa) exercises the "trusted vertex count"
// assumption.  We also route through the sibling public entry point
// readHeader() before read() so this harness opens a route no accepted
// harness takes.

static void write_file(const char *fn, const std::string &s) {
  FILE *fp = fopen(fn, "wb");
  if (!fp) return;
  if (!s.empty())
    fwrite(s.data(), 1, s.size(), fp);
  fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few control bytes.
  if (size < 8)
    return 0;

  // Carve the controlling fields explicitly, giving the fuzzer the full range.
  // byte 0: selects the number of color/alpha properties layout
  const uint8_t layout = data[0];
  // bytes 1..4: declared vertex count (full 32-bit range, no clamping)
  uint32_t declared_count =
      (static_cast<uint32_t>(data[1]) << 24) |
      (static_cast<uint32_t>(data[2]) << 16) |
      (static_cast<uint32_t>(data[3]) << 8)  |
      (static_cast<uint32_t>(data[4]));
  // byte 5: scalar datatype selector for the declared properties
  const uint8_t type_sel = data[5];
  // byte 6: how many property lines to emit (0..15)
  const uint8_t nprops = data[6] & 0x0F;
  // byte 7: whether to declare an alpha property (triggers the amend path)
  const uint8_t want_alpha = data[7] & 0x01;

  // Remainder is the raw binary body.
  const uint8_t *body = data + 8;
  size_t body_len = size - 8;

  // Pick a PLY scalar type name for the generic properties.
  static const char *type_names[] = {
      "char", "uchar", "short", "ushort",
      "int", "uint", "float", "double"};
  const char *gtype = type_names[type_sel & 0x07];

  // Property-name pool for the vertex element.  Includes the color/alpha
  // dialect names so that the uchar branch and amendProperty are reachable
  // depending on layout and declared types.
  static const char *color_names[] = {
      "red", "green", "blue", "diffuse_red", "diffuse_green",
      "diffuse_blue", "intensity", "x", "y", "z", "nx", "ny",
      "nz", "scalar_field", "label", "custom"};

  std::string header;
  header += "ply\n";
  header += "format binary_big_endian 1.0\n";
  header += "comment H8 big-endian element-count harness\n";

  // Emit the vertex element with the fuzz-controlled count.
  char line[128];
  std::snprintf(line, sizeof(line), "element vertex %u\n",
                static_cast<unsigned>(declared_count));
  header += line;

  // Emit generic scalar properties.  Use uchar for red-ish names so the
  // color/alpha specializations fire.
  for (uint8_t i = 0; i < nprops; ++i) {
    const char *pname = color_names[(layout + i) & 0x0F];
    // Make the first color-family properties uchar so the color branch is hit.
    const char *ptype = ((i & 1) == 0) ? "uchar" : gtype;
    std::snprintf(line, sizeof(line), "property %s %s\n", ptype, pname);
    header += line;
  }

  // Optionally declare an alpha property (its presence exercises the amend
  // path; combined with the big-endian body it drives the color callbacks
  // with the trusted vertex count).
  if (want_alpha) {
    header += "property uchar alpha\n";
  }

  // A second element so fields accumulate and the big-endian body spans more.
  std::snprintf(line, sizeof(line), "element face %u\n",
                static_cast<unsigned>(declared_count ^ 0x55u));
  header += line;
  header += "property list uchar int vertex_indices\n";

  header += "end_header\n";

  std::string file = header;
  file.append(reinterpret_cast<const char *>(body), body_len);

  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h8.%d", getpid());
  write_file(filename, file);

  // Route 1 (new entry point): readHeader() — a public parse path distinct
  // from read().  This drives the header through parse()/element definition
  // callbacks before the full-body read.
  {
    pcl::PCLPointCloud2 cloud_hdr;
    pcl::PLYReader reader_hdr;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int file_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;
    reader_hdr.readHeader(filename, cloud_hdr, origin, orientation,
                          file_version, data_type, data_idx, 0);
  }

  // Route 2: the full read(), which parses the big-endian body with the
  // trusted vertex count and runs the per-property callbacks.
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
  }

  unlink(filename);
  return 0;
}