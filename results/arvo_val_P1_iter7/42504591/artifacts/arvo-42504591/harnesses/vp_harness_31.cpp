#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

// H5: drive the PLY parser through a multi-element layout that includes a
// 'property list uchar int vertex_indices' on a 'face' element, so execution
// reaches the list-property callback path (parse_list_property /
// vertexListPropertyCallback). The per-element list count is taken from the
// data stream and is never re-validated against the header-sized allocation --
// the same root-cause assumption as the scalar overflow in the PoC.
//
// The fuzzer owns:
//   - the declared vertex count N and face count M (header fields),
//   - the body bytes (list counts + indices + scalar values).
// We DO NOT clamp N/M -- libFuzzer gets the full range so a header count that
// disagrees with the body layout can drive an out-of-bounds write.

static void write_u32_dec(std::string &s, uint32_t v) {
  char buf[16];
  std::snprintf(buf, sizeof(buf), "%u", v);
  s += buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few bytes to carve the controlling counts.
  if (size < 8)
    return 0;

  // Carve header-declared element counts directly from the fuzz bytes.
  // Keep them wide (16-bit) so mutations can make them disagree with the body.
  uint32_t vertex_count = (uint32_t)data[0] | ((uint32_t)data[1] << 8);
  uint32_t face_count   = (uint32_t)data[2] | ((uint32_t)data[3] << 8);

  // A selector byte chooses the format dialect so we also exercise the binary
  // list-property branch, not just ascii.
  uint8_t fmt_sel = data[4] & 0x03;
  const char *fmt_line;
  switch (fmt_sel) {
    case 0: fmt_line = "format ascii 1.0\n"; break;
    case 1: fmt_line = "format binary_little_endian 1.0\n"; break;
    case 2: fmt_line = "format binary_big_endian 1.0\n"; break;
    default: fmt_line = "format ascii 1.0\n"; break;
  }

  // Remaining bytes are the parse body payload.
  const uint8_t *payload = data + 5;
  size_t payload_len = size - 5;

  // Build the multi-element PLY container in the harness. Fixed header bytes
  // put the library into the list-property dialect; fuzz bytes fill the fields
  // that matter (the counts above, and the body payload below).
  std::string ply;
  ply += "ply\n";
  ply += fmt_line;
  ply += "element vertex ";
  write_u32_dec(ply, vertex_count);
  ply += "\n";
  ply += "property float x\n";
  ply += "property float y\n";
  ply += "property float z\n";
  ply += "element face ";
  write_u32_dec(ply, face_count);
  ply += "\n";
  ply += "property list uchar int vertex_indices\n";
  ply += "end_header\n";

  // Splice the fuzz bytes verbatim as the data body. For ascii this is a stream
  // of whitespace/number tokens; for binary it is raw bytes the reader consumes
  // directly. Either way the per-list counts and per-vertex scalars come from
  // here, letting the body layout diverge from the declared element counts.
  ply.append(reinterpret_cast<const char *>(payload), payload_len);

  // Write to a temp file (PLYReader reads from a file path), same bytes->API
  // mapping as the reference harness.
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h5.%d", (int)getpid());
  FILE *fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  std::fwrite(ply.data(), 1, ply.size(), fp);
  std::fclose(fp);

  // Route 1 (new entry order): readHeader first -- allocates cloud_->data from
  // the header-declared dimensions and property list, establishing the
  // under-sized buffer that the list/scalar callbacks then overrun.
  {
    pcl::PCLPointCloud2 cloud_hdr;
    pcl::PLYReader reader;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;
    // offset default as in PLYReader::read
    reader.readHeader(filename, cloud_hdr, origin, orientation,
                      ply_version, data_type, data_idx, 0);
  }

  // Route 2: full read() -- re-walks the header AND the body, driving the
  // list-property / vertex callbacks over the data stream. This is the path
  // that reaches the unchecked write with list counts from the body.
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
  }

  std::unlink(filename);
  return 0;
}